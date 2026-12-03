"""Agent-grade rich --help / -h renderer for ftpctl (strict man-page vs compact TTY)."""
from __future__ import annotations

import os
import sys
from typing import Mapping

COMPACT_TIP = "Tip: pass --help-full (or pipe) for full agent/man-page reference."

_ROOT_FULL = """NAME
  ftpctl — Safe FTP/FTPS/SFTP wrapper for AI agents.

USAGE
  ftpctl [GLOBAL OPTIONS] COMMAND [ARGS]...
  Global options: --version, --config <path>, -o/--output <table|json|csv|tsv>, --json, -h/--help, --help-full, --help-compact

WORKFLOWS (COMMON USER STORIES)
  1. First-Time Profile Setup:
     ftpctl profiles --sample > ~/.config/ftpctl/profiles.toml && chmod 600 ~/.config/ftpctl/profiles.toml
     # or interactive: ftpctl profiles add --name prod --protocol sftp --host sftp.example.com --username deploy --no-input --yes
     ftpctl check --profile prod
  2. Inspect & Download:
     ftpctl ls --profile prod / --limit 20 -> ftpctl stat --profile prod /data.csv -> ftpctl get --profile prod /data.csv ./data.csv
  3. Upload (Non-Readonly Profile):
     ftpctl check --profile prod -> ftpctl put --profile prod ./out.csv /in/out.csv

COMMANDS
  profiles
    Summary:     List configured profile names, protocol, host, root, readonly (no secrets).
    Safety:      [read-only]
    Required:    none
    Key flags:   --sample, --output/-o, --json, --config <path>
    Constraints: Secrets are never printed; --sample emits reference profiles.toml.
    Examples:
      ftpctl profiles
      ftpctl profiles --sample > ~/.config/ftpctl/profiles.toml && chmod 600 ~/.config/ftpctl/profiles.toml

  profiles add
    Summary:     Add a profile with a live connection probe (connect+auth+list root).
    Safety:      [mutates-local]
    Required:    --name, --protocol (sftp|ftps|ftp), --host, --username (interactive if omitted)
    Key flags:   --port, --root, --known-hosts, --no-readonly, --overwrite, --yes, --no-input
    Constraints: Non-TTY requires --no-input and --yes; unknown SFTP host keys require --yes or pre-pinned known_hosts.
    Examples:
      ftpctl profiles add --name prod --protocol sftp --host sftp.example.com --username u --port 22 --no-input --yes

  check
    Summary:     Connect, authenticate, and list profile root; report which step failed.
    Safety:      [read-only]
    Required:    --profile <name>
    Key flags:   --config <path>
    Constraints: Emits JSON with steps (connect/auth/host_key/list_root) and ok boolean.
    Examples:
      ftpctl check --profile prod

  ls
    Summary:     List a remote directory.
    Safety:      [read-only]
    Required:    --profile <name>
    Key flags:   [path] (default /), --recursive, --limit <N>, --output/-o, --json
    Constraints: Remote path confined under profile root; capped by profile max_list_entries.
    Examples:
      ftpctl ls --profile prod / --limit 50
      ftpctl ls --profile prod /exports --recursive -o csv

  stat
    Summary:     Stat a remote path.
    Safety:      [read-only]
    Required:    --profile <name> <path>
    Key flags:   --output/-o, --json
    Constraints: Remote path confined under profile root.
    Examples:
      ftpctl stat --profile prod /exports/report.csv

  get
    Summary:     Download a remote file atomically.
    Safety:      [mutates-local]
    Required:    --profile <name> <remote_path> <local_path>
    Key flags:   --overwrite
    Constraints: Guarded by profile max_download_bytes; fails if local_path exists unless --overwrite.
    Examples:
      ftpctl get --profile prod /exports/report.csv ./report.csv --overwrite

  put
    Summary:     Upload a local file (refused if profile readonly=true).
    Safety:      [mutates-remote]
    Required:    --profile <name> <local_path> <remote_path>
    Key flags:   --overwrite
    Constraints: Profiles default to readonly=true (exit 7 policy violation on put); remote path confined under profile root.
    Examples:
      ftpctl put --profile prod ./upload.csv /incoming/upload.csv

CONTRACT & GOTCHAS
  Output:      stdout = JSON by default (or table/csv/tsv with -o); errors go to stderr.
  Secrets:     Only ${FTPCTL_*} env refs in username/password/host inside 0600 profiles.toml (missing/empty -> exit 3). Never pass secrets in flags.
  SFTP keys:   RejectPolicy (never AutoAdd); pin via `ssh-keyscan -p <port> <host> >> ~/.config/ftpctl/known_hosts`.
  Help mode:   Non-TTY defaults to full; TTY defaults to compact (--help-full, --help-compact, --help --compact, FTPCTL_HELP=full|compact).
  Exit codes:  0=ok | 1=other | 2=usage/config | 3=missing env var | 4=auth | 5=host key/cert | 6=network/timeout | 7=policy violation
"""

_SUB_HELP: dict[str, str] = {
    "profiles": """NAME
  ftpctl profiles — List profiles or add a new profile.

USAGE
  ftpctl profiles [OPTIONS] [add ...]

SAFETY:      [read-only] (list/--sample) | [mutates-local] (add)
CONSTRAINTS: 0600 profiles.toml; secrets via ${FTPCTL_*} env vars only.

EXAMPLES
  ftpctl profiles
  ftpctl profiles --sample
  ftpctl profiles add --name prod --protocol sftp --host sftp.example.com --username u --no-input --yes

EXIT CODES
  0=ok | 1=other | 2=usage/config | 3=missing env var | 4=auth | 5=host key/cert | 6=network/timeout | 7=policy violation
""",
    "check": """NAME
  ftpctl check — Connect, authenticate, and list profile root.

USAGE
  ftpctl check --profile <name>

SAFETY:      [read-only]
CONSTRAINTS: Requires valid ${FTPCTL_*} env vars and SFTP known_hosts pin if SFTP.

EXAMPLES
  ftpctl check --profile prod

EXIT CODES
  0=ok | 1=other | 2=usage/config | 3=missing env var | 4=auth | 5=host key/cert | 6=network/timeout | 7=policy violation
""",
    "ls": """NAME
  ftpctl ls — List a remote directory.

USAGE
  ftpctl ls --profile <name> [OPTIONS] [path]

SAFETY:      [read-only]
CONSTRAINTS: Remote path confined under profile root; capped by max_list_entries.

EXAMPLES
  ftpctl ls --profile prod / --recursive --limit 50

EXIT CODES
  0=ok | 1=other | 2=usage/config | 3=missing env var | 4=auth | 5=host key/cert | 6=network/timeout | 7=policy violation
""",
    "stat": """NAME
  ftpctl stat — Stat a remote path.

USAGE
  ftpctl stat --profile <name> <path>

SAFETY:      [read-only]
CONSTRAINTS: Remote path confined under profile root.

EXAMPLES
  ftpctl stat --profile prod /exports/report.csv

EXIT CODES
  0=ok | 1=other | 2=usage/config | 3=missing env var | 4=auth | 5=host key/cert | 6=network/timeout | 7=policy violation
""",
    "get": """NAME
  ftpctl get — Download a remote file atomically.

USAGE
  ftpctl get --profile <name> [--overwrite] <remote_path> <local_path>

SAFETY:      [mutates-local]
CONSTRAINTS: Guarded by max_download_bytes; refuses overwrite unless --overwrite.

EXAMPLES
  ftpctl get --profile prod /exports/report.csv ./report.csv --overwrite

EXIT CODES
  0=ok | 1=other | 2=usage/config | 3=missing env var | 4=auth | 5=host key/cert | 6=network/timeout | 7=policy violation
""",
    "put": """NAME
  ftpctl put — Upload a local file.

USAGE
  ftpctl put --profile <name> [--overwrite] <local_path> <remote_path>

SAFETY:      [mutates-remote]
CONSTRAINTS: Refused if profile readonly=true (exit 7); remote path confined under profile root.

EXAMPLES
  ftpctl put --profile prod ./upload.csv /incoming/upload.csv

EXIT CODES
  0=ok | 1=other | 2=usage/config | 3=missing env var | 4=auth | 5=host key/cert | 6=network/timeout | 7=policy violation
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


def handle_help(argv: list[str], parser) -> list[str]:
    """Intercept -h/--help/--help-full/--help-compact before argparse."""
    head = argv[: argv.index("--")] if "--" in argv else argv
    direct = {"--help-full": "full", "--help-compact": "compact"}
    mods = {"--full": "full", "--compact": "compact", "--concise": "compact"}
    has_intent = any(t in ("-h", "--help") or t in direct for t in head)
    if not has_intent and argv:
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
    if not has_intent and argv:
        return argv
    mode = resolve_mode(explicit)
    if mode == "full":
        text = _SUB_HELP.get(target_cmd or "", _ROOT_FULL)
        sys.stdout.write(text)
        raise SystemExit(0)
    # Compact mode: let argparse render standard concise help + tip footer.
    if target_cmd and target_cmd in _SUB_HELP:
        parser.parse_args([target_cmd, "--help"])
    else:
        parser.print_help()
        sys.stdout.write(f"\n{COMPACT_TIP}\n")
        raise SystemExit(0)
    return cleaned
