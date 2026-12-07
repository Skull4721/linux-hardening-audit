"""Parser for sshd_config with ``Include`` and ``Match`` support.

The parser is pure: file access is injected through two callables so tests can
feed it in-memory fixtures and ``--root`` audits can point it at a mounted image.

Semantics implemented (see ``man sshd_config``):

* Keywords are case-insensitive. ``Keyword value`` and ``Keyword=value`` are both
  accepted. ``#`` starts a comment line.
* For most keywords the *first* value obtained wins. Later duplicates are kept
  only as evidence.
* ``Include`` is expanded in place. Relative paths are resolved against the
  ssh config directory, globs are expanded and sorted, and missing files are
  ignored (as sshd does for globs). Recursion is capped to avoid include loops.
* A ``Match`` line starts a conditional block that runs until the next ``Match``
  line or the end of the file the block started in. Settings inside a block are
  recorded separately so checks can flag a block that weakens a global setting
  (for example ``Match User deploy`` + ``PasswordAuthentication yes``).
  ``Match all`` is recorded as a block as well, because its settings override
  the global ones for every connection.
* An ``Include`` inside a ``Match`` block puts the included settings in that
  block. A ``Match`` line inside an included file does not carry over into the
  including file after the ``Include`` line (a documented simplification).
"""

from __future__ import annotations

import posixpath
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

Loader = Callable[[str], str | None]
Globber = Callable[[str], Iterable[str]]

MAX_INCLUDE_DEPTH = 16
_KV_RE = re.compile(r"^\s*([A-Za-z0-9]+)\s*(?:=\s*|\s+)(.*?)\s*$")


@dataclass(frozen=True)
class Directive:
    keyword: str  # lower-cased
    value: str
    source: str  # "path:line"


@dataclass
class MatchBlock:
    criteria: str
    source: str
    directives: list[Directive] = field(default_factory=list)

    def get(self, keyword: str) -> Directive | None:
        keyword = keyword.lower()
        for d in self.directives:
            if d.keyword == keyword:
                return d
        return None


@dataclass
class SshdConfig:
    globals: list[Directive] = field(default_factory=list)
    matches: list[MatchBlock] = field(default_factory=list)
    files_read: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def get(self, keyword: str) -> Directive | None:
        """Effective global directive (first one wins), or None if unset."""
        keyword = keyword.lower()
        for d in self.globals:
            if d.keyword == keyword:
                return d
        return None

    def value(self, keyword: str, default: str | None = None) -> str | None:
        d = self.get(keyword)
        return d.value if d else default

    def match_overrides(self, keyword: str) -> list[tuple[MatchBlock, Directive]]:
        out = []
        for block in self.matches:
            d = block.get(keyword)
            if d is not None:
                out.append((block, d))
        return out


def _split_value(raw: str) -> str:
    """Strip one level of surrounding double quotes, like sshd does for paths."""
    raw = raw.strip()
    if len(raw) >= 2 and raw[0] == raw[-1] == '"':
        return raw[1:-1]
    return raw


def parse_sshd_config(
    path: str,
    loader: Loader,
    globber: Globber,
    config_dir: str = "/etc/ssh",
) -> SshdConfig | None:
    """Parse ``path`` and everything it includes. Returns None if ``path`` is missing."""
    text = loader(path)
    if text is None:
        return None
    cfg = SshdConfig()
    _parse_text(text, path, cfg, None, loader, globber, config_dir, depth=0)
    return cfg


def _parse_text(
    text: str,
    path: str,
    cfg: SshdConfig,
    inherited_match: MatchBlock | None,
    loader: Loader,
    globber: Globber,
    config_dir: str,
    depth: int,
) -> None:
    cfg.files_read.append(path)
    current = inherited_match
    for lineno, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = _KV_RE.match(stripped)
        if not m:
            cfg.warnings.append(f"{path}:{lineno}: could not parse line")
            continue
        keyword, value = m.group(1).lower(), _split_value(m.group(2))
        where = f"{path}:{lineno}"
        if keyword == "match":
            # "Match all" is kept as a block too: its settings apply to every
            # connection and override globals, so checks must see them.
            current = MatchBlock(criteria=value, source=where)
            cfg.matches.append(current)
            continue
        if keyword == "include":
            if depth >= MAX_INCLUDE_DEPTH:
                cfg.warnings.append(f"{where}: Include depth limit reached, skipped")
                continue
            for raw_pattern in value.split():
                pattern = raw_pattern
                if not pattern.startswith("/"):
                    pattern = posixpath.join(config_dir, pattern)
                for inc_path in sorted(globber(pattern)):
                    inc_text = loader(inc_path)
                    if inc_text is None:
                        continue
                    _parse_text(inc_text, inc_path, cfg, current, loader, globber, config_dir, depth + 1)
            continue
        directive = Directive(keyword=keyword, value=value, source=where)
        if current is None:
            cfg.globals.append(directive)
        else:
            current.directives.append(directive)
