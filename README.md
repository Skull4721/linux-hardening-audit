# linux-hardening-audit

[![CI](https://github.com/Skull4721/linux-hardening-audit/actions/workflows/ci.yml/badge.svg)](https://github.com/Skull4721/linux-hardening-audit/actions/workflows/ci.yml)

A Linux server security audit tool with a matching Ansible remediation role.
It checks a server against 34 practical, CIS Benchmark-style controls, gives a
severity-weighted score with evidence and a fix for every finding, and the
`hardening` Ansible role fixes most of those findings idempotently.

![HTML report for the sandbox container](docs/sandbox-report.png)

## The problem

A new VPS or a server that has been running for years tends to drift: password
SSH logins left on by cloud-init, a `NOPASSWD` sudo rule someone added "for now",
no firewall, no automatic security updates, no audit trail. Full CIS tooling is
heavy and often needs an agent or a paid licence. Admins of small fleets need
something that:

1. runs on a plain server with nothing to install (Python standard library only),
2. works without root and says clearly which checks needed root,
3. explains *why* each check failed (the file and line) and *how* to fix it, and
4. comes with automation to apply the fixes safely and prove the score went up.

## Features

- **34 checks** across SSH, accounts, file permissions, firewall, updates, time
  sync, auditd, password policy, kernel network parameters, core dumps and
  legacy services. Run `hardening-audit list` for the full list.
- **Real sshd_config parsing**: `Include` (globs, relative paths, loops capped),
  `Match` blocks (including `Match all`), `Keyword=value` syntax, first-value-wins.
  A `Match User deploy` block that turns `PasswordAuthentication yes` back on is
  reported with its file and line.
- **Four result states**: pass, fail, not applicable (for example no sshd
  installed) and needs root. Needs-root and N/A checks are left out of the score,
  so a non-root run is not punished for what it cannot read.
- **Reports**: coloured console summary, JSON (for pipelines) and a
  self-contained HTML report with score, findings by severity, evidence,
  remediation, the Ansible tag that fixes it, and the CIS area.
- **Offline audits**: `--root /mnt/image` audits a mounted disk image or chroot.
- **Before/after comparison**: `hardening-audit compare before.json after.json
  --require-improvement --fail-on-regression` for CI gates.
- **Ansible role** with one tag per control area, opt-out variables for every
  control, an sshd lockout guard, `sshd -t` validation and check-mode support.
- **CI** audits the GitHub runner, uploads the HTML report, then applies the
  playbook to a throwaway runner, re-runs the audit and fails if the score did
  not go up or any check regressed.

### Checks

| Area | IDs | What is checked |
|---|---|---|
| SSH | SSH-01..08 | PermitRootLogin, PasswordAuthentication, PermitEmptyPasswords, MaxAuthTries <= 4, X11Forwarding, protocol 1 / weak ciphers, MACs, KEX, sshd_config and host key permissions |
| Accounts | ACC-01..04, AUTH-01 | UID 0 other than root, empty passwords, inactivity lock (useradd default + per account), sudo `NOPASSWD` / `!authenticate`, pwquality `minlen >= 14` with pam_pwquality in the PAM stack |
| File permissions | FILE-01..05 | /etc/passwd, shadow, group, gshadow ownership and mode; world-writable files (and non-sticky world-writable dirs) in /etc, /usr/bin, /usr/sbin, /usr/local, /boot ... |
| Network / kernel | NET-01, KRN-01..08 | ufw, firewalld or an nftables input chain that drops; ip_forward, accept/secure/send redirects, source routing, syncookies, rp_filter, ASLR, core dumps (`* hard core 0` + `fs.suid_dumpable`) |
| System | SYS-01..02, LOG-01..02 | unattended-upgrades or dnf-automatic, chrony / timesyncd / ntpd running, auditd installed and running, audit rules present |
| Services | SVC-01..03 | telnet, rsh/rlogin/rexec, FTP servers not installed or running |

Severities map to score weights: critical 10, high 5, medium 3, low 1. The score
is points passed divided by points assessed. Each check names its CIS Benchmark
*area* (for example "Network Configuration > Network Parameters") rather than a
control number, because control numbers differ between benchmark versions and
distributions and I did not want to cite numbers I could not verify.

## Architecture

```mermaid
flowchart LR
    subgraph IO["I/O layer (host.py, sources.py)"]
        HR[HostReader<br/>read files, stat, glob,<br/>read-only commands] --> S[Named sources<br/>sshd, passwd, shadow, sysctl,<br/>units, packages, ...]
    end
    subgraph Pure["Pure logic (no I/O)"]
        P[Parsers<br/>sshd_config + Include/Match,<br/>passwd, shadow, dpkg, systemctl]
        C[34 check functions<br/>data in -> Outcome out]
        SC[Scoring]
    end
    S --> P
    S -->|"value / None / NEEDS_ROOT"| R[Runner<br/>gathers each source once,<br/>applies needs-root rule]
    R --> C --> SC
    SC --> O1[Console]
    SC --> O2[JSON]
    SC --> O3[HTML]
    O2 --> CMP[compare<br/>before vs after]
    O3 -. "Ansible tag per finding" .-> A[Ansible role 'hardening'<br/>ssh, sysctl, firewall, auditd, ...]
    A -. "re-audit" .-> HR
```

- `src/hardening_audit/checks/*.py`: each check is a plain function whose
  parameter names are the data sources it needs, for example
  `def ssh_permit_root_login(sshd: SshdConfig | None) -> Outcome`. The
  `@check` decorator stores the id, severity, CIS area and remediation text.
- `sources.py` turns a `HostReader` into those values. A source returns `None`
  when the thing does not exist (no sshd), or `NEEDS_ROOT` when it exists but
  cannot be read. The runner turns `NEEDS_ROOT` into a "needs root" result
  without calling the check, unless the check opts in to partial data (the
  firewall check can pass on ufw evidence even if the nftables ruleset needs root).
- `host.py` is the only module that touches the system. Commands
  (`systemctl`, `nft`, `rpm`) run only against the live host, never against `--root`.

```
src/hardening_audit/   cli, runner, report, host, sources, demo, parsers/, checks/
tests/                 103 tests + fixtures (sshd configs, passwd/shadow, sudoers,
                       dpkg status, systemctl output, nftables rulesets)
ansible/               ansible.cfg, requirements.yml, playbooks/harden.yml,
                       inventory/hosts.example.yml, roles/hardening/{tasks,handlers,defaults,templates,meta}
.github/workflows/     ci.yml
docs/                  screenshots and the real sandbox report (HTML + JSON)
```

## Quick start

Requires Python 3.11+ and nothing else. The tool targets Linux servers.

### Mac / Linux

```bash
git clone https://github.com/Skull4721/linux-hardening-audit.git
cd linux-hardening-audit
python3 -m venv .venv && . .venv/bin/activate
pip install -e .

# 1. Try it safely: audit a generated sample host (nothing on your machine is read or changed)
hardening-audit demo --profile weak --html reports/demo-weak.html
hardening-audit demo --profile hardened

# 2. Audit this Linux machine (non-root first, then root for full coverage)
hardening-audit scan --html reports/me.html --json reports/me.json
sudo .venv/bin/hardening-audit scan --html reports/me-root.html

# Without installing: PYTHONPATH=src python3 -m hardening_audit scan
```

The checks are Linux-specific: scanning a Mac itself is not supported.

### Windows

Use WSL 2 with Ubuntu (`wsl --install -d Ubuntu`), then follow the Linux steps
inside the WSL shell. Expect some host-level checks (firewall, auditd) to fail
when scanning a WSL distro, because Windows handles those, much like a container.

### Useful options

```bash
hardening-audit list                              # all checks with severity and Ansible tag
hardening-audit scan --only SSH --only KRN-0      # filter by id prefix or category
hardening-audit scan --skip KRN-01                # skip a check (e.g. Docker hosts need forwarding)
hardening-audit scan --format json                # JSON on stdout
hardening-audit scan --fail-under 80              # exit 1 if the score is below 80
hardening-audit scan --root /mnt/server-image     # offline audit of a mounted image
hardening-audit compare before.json after.json --require-improvement --fail-on-regression
```

## Fixing findings with Ansible

```bash
pip install -r requirements-ansible.txt
cd ansible
ansible-galaxy collection install -r requirements.yml
cp inventory/hosts.example.yml inventory/hosts.yml   # edit hosts

ansible-playbook -i inventory/hosts.yml playbooks/harden.yml --check --diff   # dry run
ansible-playbook -i inventory/hosts.yml playbooks/harden.yml --tags ssh,sysctl
ansible-playbook -i inventory/hosts.yml playbooks/harden.yml
```

| Tag | What the role does |
|---|---|
| `ssh` | Ensures `Include /etc/ssh/sshd_config.d/*.conf` is at the top of sshd_config, installs `00-hardening.conf` (validated with `sshd -t -f`), sets sshd_config and host key modes, then validates the full config with `sshd -t` and reloads only a running sshd |
| `permissions` | passwd/group 0644 root:root, shadow/gshadow 0640 root:shadow |
| `accounts` | `INACTIVE=30` default, locks accounts with empty passwords; optional `chage --inactive` for existing users |
| `sysctl`, `coredumps` | `/etc/sysctl.d/60-hardening.conf` via `ansible.posix.sysctl`; `* hard core 0` in limits.d |
| `updates` | unattended-upgrades + `20auto-upgrades` |
| `firewall` | installs ufw, **allows SSH first**, then default-deny incoming and enable |
| `timesync` | systemd-timesyncd unless chrony/ntp is already installed |
| `auditd` | auditd + rules for identity files, sudoers, sshd config, sudo/su and kernel modules |
| `pwquality` | libpam-pwquality + `minlen = 14`, `minclass = 3` |
| `services` | purges telnet, rsh and FTP server packages that are installed |

Every area can be switched off (`hardening_firewall: false`, ...) and the values
are in `roles/hardening/defaults/main.yml`. Safety features:

- **Lockout guard**: before disabling SSH password logins on a remote host, the
  role looks for a non-empty `authorized_keys` under /root or /home and stops
  with a clear message if there is none.
- **Validation**: sshd changes go through `validate: sshd -t -f %s`, and the
  handler runs `sshd -t` on the full config before reloading.
- **Check mode**: `--check --diff` runs end to end. Tasks that need a binary
  that is not installed yet are skipped in check mode instead of failing.
- **Idempotence**: CI runs the playbook twice and requires `changed=0` on the
  second run.

What the role deliberately does not change: `NOPASSWD` sudo rules (automation
often depends on them), extra UID 0 accounts and world-writable files (these need
a person to investigate), and `Match` blocks in sshd_config.

## Real result: this sandbox container

I ran the audit as root inside the Ubuntu 24.04 container this project was built
in. Result: **61.8 / 100 (grade D)**, 13 passed, 13 failed, 8 not applicable
(no OpenSSH server installed), 0 errors. The full report is in
[`docs/sandbox-report.html`](docs/sandbox-report.html) and
[`docs/sandbox-report.json`](docs/sandbox-report.json); the screenshot at the
top of this page is that report. Run as a normal user, the same container
scored 63.1 with 3 checks marked "needs root" (empty passwords in /etc/shadow,
sudoers, nftables ruleset). A full root scan took about 0.25 s wall time.

Containers fail some host-level checks by design, and the report says so in a
banner when it detects one (here PID 1 is not an init system):

- **No firewall, auditd or time daemon**: in a container these belong to the host.
- **Kernel parameters** such as `accept_redirects` and `rp_filter` come from the
  network namespace the container runtime set up.
- **No unattended-upgrades**: container images are usually rebuilt instead of
  patched in place.
- **`NOPASSWD` sudo** for the sandbox user is real and correctly reported.

The demo profiles show the other end. `hardening-audit demo --profile weak`
scores 20 (grade F, 28 of 34 checks failing) and `--profile hardened` scores 100:

![HTML report for the weak demo host](docs/demo-weak-report.png)

## Testing

```bash
pip install -r requirements-dev.txt
ruff check . && ruff format --check .
pytest --cov                     # 103 tests, 97% coverage (line + branch)

pip install -r requirements-ansible.txt
cd ansible && ansible-galaxy collection install -r requirements.yml
ansible-playbook --syntax-check -i inventory/hosts.example.yml playbooks/harden.yml
ansible-lint                     # production profile
```

Tests cover each check with fixtures (real-world style sshd configs with
Include and Match, passwd/shadow with edge cases, sudoers with commented-out
NOPASSWD lines, dpkg status with removed-but-configured packages, systemctl
output, nftables rulesets from a Docker host versus a filtering host), the
needs-root rule, offline `--root` scanning of generated trees, the report
renderers (including HTML escaping), the CLI exit codes, and a smoke test that
scans the machine running the tests and requires zero errors.

## Design decisions and trade-offs

- **Standard library only.** A security tool you have to `pip install` a stack
  for is a tool people do not run on production servers. The cost is a
  hand-written HTML template instead of Jinja.
- **Pure checks, thin I/O.** Every check gets plain data, so it is tested with
  fixtures and never needs a real server. The same design gives `--root` audits
  and the demo mode for free.
- **Parse sshd_config instead of `sshd -T`.** `sshd -T` is the most accurate
  view but needs root and a working sshd. Parsing works as a normal user, works
  on offline images, and can point at the file and line that caused a finding.
  Trade-off: the parser models the rules that matter for these checks, not every
  sshd behaviour.
- **Runtime sysctl values, not config files.** The checks read `/proc/sys`,
  which is what the kernel actually does. A setting that is in
  `/etc/sysctl.d` but not applied yet still fails, which is the honest answer.
- **Drop-in file for sshd.** The role writes `sshd_config.d/00-hardening.conf`
  instead of editing the distribution's sshd_config line by line. It survives
  package upgrades and is easy to remove.
- **Score excludes what was not assessed.** Otherwise a non-root run or a host
  without sshd would get a misleadingly low or high score. The counts of
  needs-root and N/A checks are shown next to the score.

## Limitations

- The Ansible role targets Debian/Ubuntu. The audit has RHEL-family logic
  (dnf-automatic, rpm, firewalld, `ssh_keys` group) but it has only been run on
  Ubuntu here.
- The playbook was linted (`ansible-lint` production profile) and
  syntax-checked locally, but not applied in this sandbox, on purpose. Applying
  it is done in CI on a disposable GitHub runner.
- sshd parsing: a `Match` block that starts inside an included file is treated
  as ending at the end of that file. Match criteria are not evaluated; any
  block that weakens a setting is reported.
- The firewall check confirms a firewall is active, not that its rules are good.
- World-writable scanning covers a fixed list of system directories and stops at
  filesystem boundaries; it is not a full-disk scan.
- This is a practical subset of CIS-style controls, not a CIS certification
  tool, and the score is this tool's own weighting.

## Ideas for later

- RHEL-family tasks in the role (firewalld, dnf-automatic, authselect).
- More controls: mount options for /tmp, AppArmor/SELinux state, cron
  permissions, login banners, journald persistence.
- `--format sarif` for GitHub code scanning, and a Prometheus textfile output
  for fleet dashboards.
- Run the audit over SSH against many hosts in parallel.

## License

MIT. See [LICENSE](LICENSE).
