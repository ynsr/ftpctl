"""Agent-grade rich --help / -h renderer for ftpctl (dense man-page vs compact TTY)."""
from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping

COMPACT_TIP = "Tip: pass --help-full (or pipe) for full agent/man-page reference."

_ROOT_FULL = """NAME: ftpctl — Safe FTP/FTPS/SFTP wrapper for AI agents.
USAGE: ftpctl [GLOBAL OPTIONS] COMMAND [ARGS]...  (global: --version, --config, -o/--output, --json, -h/--help)

WORKFLOWS
  1. Profile Setup: ftpctl profiles --sample > ~/.config/ftpctl/profiles.toml && chmod 600 ...
     # or: ftpctl profiles add --name prod --protocol sftp --host sftp.example.com --username u --no-input --yes
     -> ftpctl check --profile prod
  2. Inspect & Download: ftpctl ls --profile prod / --limit 20 -> ftpctl stat --profile prod /data.csv
     -> ftpctl get --profile prod /data.csv ./data.csv
  3. Upload: ftpctl check --profile prod -> ftpctl put --profile prod ./out.csv /in/out.csv

COMMANDS
  profiles [read-only] — List profile names, protocol, host, root, readonly (no secrets).
    flags: --sample, --output/-o, --json, --config | note: --sample emits reference profiles.toml.
    ex: ftpctl profiles ; ftpctl profiles --sample > ~/.config/ftpctl/profiles.toml
  profiles add [mutates-local] — Add a profile with a live connection probe (connect+auth+list root).
    req: --name, --protocol, --host, --username | flags: --port, --root, --known-hosts, --no-readonly, --yes
    note: Non-TTY requires --no-input --yes; unknown SFTP host keys require --yes or pinned known_hosts.
    ex: ftpctl profiles add --name prod --protocol sftp --host sftp.example.com --username u --port 22 --no-input --yes
  check [read-only] — Connect, authenticate, and list profile root; report failing step.
    req: --profile <name> | flags: --config | note: Emits JSON with steps and ok boolean.
    ex: ftpctl check --profile prod
  ls [read-only] — List a remote directory.
    req: --profile <name> | flags: [path], --recursive, --limit, -o/--output | note: Confined; max_list_entries cap.
    ex: ftpctl ls --profile prod / --limit 50 ; ftpctl ls --profile prod /exports --recursive -o csv
  stat [read-only] — Stat a remote path.
    req: --profile <name> <path> | flags: --output/-o, --json | note: Remote path confined under profile root.
    ex: ftpctl stat --profile prod /exports/report.csv
  get [mutates-local] — Download a remote file atomically.
    req: --profile <name> <remote_path> <local_path> | flags: --overwrite | note: Guarded by max_download_bytes.
    ex: ftpctl get --profile prod /exports/report.csv ./report.csv --overwrite
  put [mutates-remote] — Upload a local file (refused if profile readonly=true).
    req: --profile <name> <local> <remote> | flags: --overwrite | note: readonly=true (exit 7); confined under root.
    ex: ftpctl put --profile prod ./upload.csv /incoming/upload.csv

CONTRACT & GOTCHAS
  Output:      stdout = JSON by default (or table/csv/tsv with -o); errors -> stderr.
  Secrets:     Only ${FTPCTL_*} env refs in 0600 profiles.toml (missing -> exit 3). Never in flags.
  SFTP keys:   RejectPolicy (never AutoAdd); pin via `ssh-keyscan -p <port> <host> >> ~/.config/ftpctl/known_hosts`.
  Help mode:   Non-TTY=full; TTY=compact (--help-full, --help-compact, --help --compact, FTPCTL_HELP).
  Exit codes:  0=ok | 1=other | 2=usage/cfg | 3=env | 4=auth | 5=hostkey | 6=net | 7=policy
"""

_SUB_HELP: dict[str, str] = {
    "profiles": """NAME: ftpctl profiles — List profiles or add a new profile.
USAGE: ftpctl profiles [OPTIONS] [add ...]
SAFETY: [read-only] (list/--sample), [mutates-local] (add) | CONSTRAINTS: 0600 profiles.toml; ${FTPCTL_*} env secrets.
EXAMPLES: ftpctl profiles ; ftpctl profiles --sample
EXIT CODES: 0=ok | 1=other | 2=usage/cfg | 3=env | 4=auth | 5=hostkey | 6=net | 7=policy
""",
    "check": """NAME: ftpctl check — Connect, authenticate, and list profile root.
USAGE: ftpctl check --profile <name>
SAFETY: [read-only] | CONSTRAINTS: Requires ${FTPCTL_*} env vars and SFTP known_hosts pin if SFTP.
EXAMPLES: ftpctl check --profile prod
EXIT CODES: 0=ok | 1=other | 2=usage/cfg | 3=env | 4=auth | 5=hostkey | 6=net | 7=policy
""",
    "ls": """NAME: ftpctl ls — List a remote directory.
USAGE: ftpctl ls --profile <name> [OPTIONS] [path]
SAFETY: [read-only] | CONSTRAINTS: Confined under profile root; capped by max_list_entries.
EXAMPLES: ftpctl ls --profile prod / --recursive --limit 50
EXIT CODES: 0=ok | 1=other | 2=usage/cfg | 3=env | 4=auth | 5=hostkey | 6=net | 7=policy
""",
    "stat": """NAME: ftpctl stat — Stat a remote path.
USAGE: ftpctl stat --profile <name> <path>
SAFETY: [read-only] | CONSTRAINTS: Remote path confined under profile root.
EXAMPLES: ftpctl stat --profile prod /exports/report.csv
EXIT CODES: 0=ok | 1=other | 2=usage/cfg | 3=env | 4=auth | 5=hostkey | 6=net | 7=policy
""",
    "get": """NAME: ftpctl get — Download a remote file atomically.
USAGE: ftpctl get --profile <name> [--overwrite] <remote_path> <local_path>
SAFETY: [mutates-local] | CONSTRAINTS: Guarded by max_download_bytes; refuses overwrite unless --overwrite.
EXAMPLES: ftpctl get --profile prod /exports/report.csv ./report.csv --overwrite
EXIT CODES: 0=ok | 1=other | 2=usage/cfg | 3=env | 4=auth | 5=hostkey | 6=net | 7=policy
""",
    "put": """NAME: ftpctl put — Upload a local file.
USAGE: ftpctl put --profile <name> [--overwrite] <local_path> <remote_path>
SAFETY: [mutates-remote] | CONSTRAINTS: Refused if readonly=true (exit 7); confined under profile root.
EXAMPLES: ftpctl put --profile prod ./upload.csv /incoming/upload.csv
EXIT CODES: 0=ok | 1=other | 2=usage/cfg | 3=env | 4=auth | 5=hostkey | 6=net | 7=policy
""",
}


def resolve_mode(explicit: str | None, env: Mapping[str, str] | None = None, is_tty: bool | None = None) -> str:
    if explicit in ("full", "compact"):
        return explicit
    environ = env if env is not None else os.environ
    for var in ("FTPCTL_HELP", "CLI_HELP_MODE"):
        val = (environ.get(var) or "").strip().lower()
        if val in ("full", "compact"):
            return val
    return "compact" if (sys.stdout.isatty() if is_tty is None else is_tty) else "full"


def handle_help(argv: list[str], parser: argparse.ArgumentParser) -> list[str]:
    """Intercept -h/--help/--help-full/--help-compact before argparse."""
    head = argv[: argv.index("--")] if "--" in argv else argv
    direct = {"--help-full": "full", "--help-compact": "compact"}
    mods = {"--full": "full", "--compact": "compact", "--concise": "compact"}
    has_intent = any(t in ("-h", "--help") or t in direct for t in head)
    if not has_intent:
        return argv
    explicit: str | None = None
    cleaned: list[str] = []
    target_cmd: str | None = None
    for i, tok in enumerate(argv):
        if tok == "--":
            cleaned.extend(argv[i:])
            break
        if tok in direct:
            explicit = direct[tok]
            has_intent = True
        elif has_intent and tok in mods:
            explicit = mods[tok]
        elif tok in ("-h", "--help"):
            has_intent = True
        else:
            if target_cmd is None and not tok.startswith("-"):
                target_cmd = tok
            cleaned.append(tok)
    if not has_intent:
        return argv
    mode = resolve_mode(explicit)
    if mode == "full":
        text = _SUB_HELP.get(target_cmd or "", _ROOT_FULL)
        sys.stdout.write(text)
        raise SystemExit(0)
    sub_parser = None
    if target_cmd:
        for action in parser._actions:
            if isinstance(action, argparse._SubParsersAction) and target_cmd in action.choices:
                sub_parser = action.choices[target_cmd]
                break
    (sub_parser or parser).print_help()
    sys.stdout.write(f"\n{COMPACT_TIP}\n")
    raise SystemExit(0)
