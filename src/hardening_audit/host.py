"""Thin I/O layer: reads files, stats paths and runs read-only commands.

Everything here is deliberately boring. Checks never touch the host directly;
they receive the values that ``sources.py`` builds from a ``HostReader``.

``root`` lets you audit a mounted image or a fixture tree (``--root /mnt/img``).
Commands such as ``systemctl`` are only run when auditing the live host
(``root == "/"``), because their output describes the running system, not the
files under ``root``.
"""

from __future__ import annotations

import glob as _glob
import os
import shutil
import stat
import subprocess
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from .parsers.common import parse_passwd


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str


Runner = Callable[[Sequence[str]], CommandResult | None]


def subprocess_runner(argv: Sequence[str], timeout: float = 20.0) -> CommandResult | None:
    """Run a read-only command. Returns None if the binary is not installed."""
    if shutil.which(argv[0]) is None:
        return None
    try:
        proc = subprocess.run(  # noqa: S603 - argv is a fixed list built by this package
            list(argv),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            env={**os.environ, "LC_ALL": "C", "SYSTEMD_COLORS": "0"},
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return CommandResult(returncode=-1, stdout="", stderr=str(exc))
    return CommandResult(proc.returncode, proc.stdout, proc.stderr)


@dataclass(frozen=True)
class FileStat:
    path: str
    mode: int  # permission bits including setuid/setgid/sticky (S_IMODE)
    uid: int
    gid: int
    owner: str
    group: str
    is_dir: bool = False
    is_symlink: bool = False

    @property
    def octal(self) -> str:
        return f"{self.mode:04o}"


class HostReader:
    def __init__(
        self,
        root: str = "/",
        runner: Runner = subprocess_runner,
        is_root: bool | None = None,
    ) -> None:
        self.root = os.path.abspath(root)
        self.live = self.root == "/"
        self._runner = runner
        self.is_root = (os.geteuid() == 0) if is_root is None else is_root
        self._users: dict[int, str] | None = None
        self._groups: dict[int, str] | None = None

    # -- paths -------------------------------------------------------------
    def host_path(self, path: str) -> str:
        """Map an absolute in-host path to the real path under ``root``."""
        if self.live:
            return path
        return os.path.join(self.root, path.lstrip("/"))

    def display_path(self, real: str) -> str:
        if self.live:
            return real
        rel = os.path.relpath(real, self.root)
        return "/" + rel if rel != "." else "/"

    # -- files -------------------------------------------------------------
    def read_text(self, path: str) -> str | None:
        """Return file text, None if missing. Raises PermissionError if unreadable."""
        try:
            with open(self.host_path(path), encoding="utf-8", errors="replace") as fh:
                return fh.read()
        except (FileNotFoundError, NotADirectoryError, IsADirectoryError):
            return None

    def glob(self, pattern: str) -> list[str]:
        """Glob an in-host pattern; returns in-host paths, sorted."""
        matches = _glob.glob(self.host_path(pattern))
        return sorted(self.display_path(m) for m in matches)

    def read_many(self, patterns: Sequence[str]) -> dict[str, str]:
        """Read every file matching any pattern. Raises PermissionError if any is unreadable."""
        out: dict[str, str] = {}
        for pattern in patterns:
            for path in self.glob(pattern) if any(c in pattern for c in "*?[") else [pattern]:
                text = self.read_text(path)
                if text is not None:
                    out[path] = text
        return out

    def exists(self, path: str) -> bool:
        return os.path.lexists(self.host_path(path))

    def is_dir(self, path: str) -> bool:
        return os.path.isdir(self.host_path(path))

    def dir_readable(self, path: str) -> bool:
        return os.access(self.host_path(path), os.R_OK | os.X_OK)

    def stat(self, path: str) -> FileStat | None:
        try:
            st = os.lstat(self.host_path(path))
        except (FileNotFoundError, NotADirectoryError):
            return None
        return self._to_filestat(path, st)

    def _to_filestat(self, path: str, st: os.stat_result) -> FileStat:
        return FileStat(
            path=path,
            mode=stat.S_IMODE(st.st_mode),
            uid=st.st_uid,
            gid=st.st_gid,
            owner=self.user_name(st.st_uid),
            group=self.group_name(st.st_gid),
            is_dir=stat.S_ISDIR(st.st_mode),
            is_symlink=stat.S_ISLNK(st.st_mode),
        )

    def walk_world_writable(
        self, top: str, max_entries: int = 50_000
    ) -> tuple[list[FileStat], list[str], int]:
        """Find world-writable entries below ``top`` without following symlinks.

        Returns (entries, unreadable_dirs, scanned_count). Stays on one filesystem
        so a mounted network share or /proc does not get walked.
        """
        found: list[FileStat] = []
        unreadable: list[str] = []
        scanned = 0
        real_top = self.host_path(top)
        try:
            top_dev = os.lstat(real_top).st_dev
        except FileNotFoundError:
            return found, unreadable, scanned

        def onerror(err: OSError) -> None:
            if err.filename:
                unreadable.append(self.display_path(str(err.filename)))

        for dirpath, dirnames, filenames in os.walk(real_top, onerror=onerror):
            keep = []
            for name in dirnames + filenames:
                full = os.path.join(dirpath, name)
                try:
                    st = os.lstat(full)
                except OSError:
                    continue
                scanned += 1
                if stat.S_ISDIR(st.st_mode) and st.st_dev == top_dev and name in dirnames:
                    keep.append(name)
                if stat.S_ISLNK(st.st_mode):
                    continue
                if st.st_mode & stat.S_IWOTH:
                    found.append(self._to_filestat(self.display_path(full), st))
                if scanned >= max_entries:
                    dirnames[:] = []
                    return found, unreadable, scanned
            dirnames[:] = [d for d in dirnames if d in keep]
        return found, unreadable, scanned

    # -- identity ------------------------------------------------------------
    def _load_ids(self) -> None:
        self._users, self._groups = {}, {}
        try:
            passwd = self.read_text("/etc/passwd") or ""
        except PermissionError:
            passwd = ""
        for entry in parse_passwd(passwd):
            self._users.setdefault(entry.uid, entry.name)
        try:
            group = self.read_text("/etc/group") or ""
        except PermissionError:
            group = ""
        for line in group.splitlines():
            parts = line.split(":")
            if len(parts) >= 3 and parts[2].isdigit():
                self._groups.setdefault(int(parts[2]), parts[0])

    def user_name(self, uid: int) -> str:
        if self._users is None:
            self._load_ids()
        return (self._users or {}).get(uid, str(uid))

    def group_name(self, gid: int) -> str:
        if self._groups is None:
            self._load_ids()
        return (self._groups or {}).get(gid, str(gid))

    # -- commands ------------------------------------------------------------
    def run(self, argv: Sequence[str]) -> CommandResult | None:
        """Run a command against the live host. Returns None offline or if missing."""
        if not self.live:
            return None
        return self._runner(argv)
