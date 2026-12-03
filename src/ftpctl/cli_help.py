"""Agent-grade rich --help / -h renderer for ftpctl (dense man-page vs compact TTY)."""
from __future__ import annotations

import argparse
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass

COMPACT_TIP = "Tip: pass --help-full (or pipe) for full agent/man-page reference."

_HELP_FLAGS = frozenset(("-h", "--help", "--help-full", "--help-compact", "--full", "--compact", "--concise"))
_GLOBAL_OPTS = frozenset(("-h", "--help", "--version", "--config", "-o", "--output", "--json"))
_NO_ARG_ACTIONS = (
    argparse._StoreTrueAction,
    argparse._StoreFalseAction,
    argparse._StoreConstAction,
    argparse._AppendConstAction,
    argparse._CountAction,
    argparse._VersionAction,
    argparse._HelpAction,
)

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


@dataclass(frozen=True)
class _LeafSpec:
    name: str
    summary: str
    usage: str
    safety: str
    constraints: str = ""
    examples: str = ""


@dataclass(frozen=True)
class _GroupSpec:
    name: str
    summary: str
    usage: str
    subcommands: tuple[str, ...]
    examples: str = ""


_GROUPS: dict[tuple[str, ...], _GroupSpec] = {
    ("profiles",): _GroupSpec(
        name="ftpctl profiles",
        summary="List profiles or add a new profile.",
        usage="ftpctl profiles [OPTIONS] [add ...]",
        subcommands=(
            "  add [mutates-local] — Add a profile with a live connection probe (connect+auth+list root).\n"
            "    req: --name, --protocol, --host, --username | flags: --port, --root, --known-hosts, "
            "--no-readonly, --yes\n"
            "    note: Non-TTY requires --no-input --yes; unknown SFTP host keys require --yes or pinned known_hosts.\n"
            "    ex: ftpctl profiles add --name prod --protocol sftp --host sftp.example.com "
            "--username u --port 22 --no-input --yes",
        ),
        examples="ftpctl profiles ; ftpctl profiles --sample > ~/.config/ftpctl/profiles.toml",
    ),
}

_LEAVES: dict[tuple[str, ...], _LeafSpec] = {
    ("profiles", "add"): _LeafSpec(
        name="ftpctl profiles add",
        summary="Add a profile with a live connection probe (connect+auth+list root).",
        usage="ftpctl profiles add [OPTIONS]",
        safety="[mutates-local]",
        constraints="Non-TTY requires --no-input --yes; unknown SFTP host keys require --yes or pinned known_hosts.",
        examples=(
            "ftpctl profiles add --name prod --protocol sftp --host sftp.example.com "
            "--username u --port 22 --no-input --yes"
        ),
    ),
    ("check",): _LeafSpec(
        name="ftpctl check",
        summary="Connect, authenticate, and list profile root.",
        usage="ftpctl check --profile <name>",
        safety="[read-only]",
        constraints="Requires ${FTPCTL_*} env vars and SFTP known_hosts pin if SFTP.",
        examples="ftpctl check --profile prod",
    ),
    ("ls",): _LeafSpec(
        name="ftpctl ls",
        summary="List a remote directory.",
        usage="ftpctl ls --profile <name> [OPTIONS] [path]",
        safety="[read-only]",
        constraints="Confined under profile root; capped by max_list_entries.",
        examples="ftpctl ls --profile prod / --recursive --limit 50",
    ),
    ("stat",): _LeafSpec(
        name="ftpctl stat",
        summary="Stat a remote path.",
        usage="ftpctl stat --profile <name> <path>",
        safety="[read-only]",
        constraints="Remote path confined under profile root.",
        examples="ftpctl stat --profile prod /exports/report.csv",
    ),
    ("get",): _LeafSpec(
        name="ftpctl get",
        summary="Download a remote file atomically.",
        usage="ftpctl get --profile <name> [--overwrite] <remote_path> <local_path>",
        safety="[mutates-local]",
        constraints="Guarded by max_download_bytes; refuses overwrite unless --overwrite.",
        examples="ftpctl get --profile prod /exports/report.csv ./report.csv --overwrite",
    ),
    ("put",): _LeafSpec(
        name="ftpctl put",
        summary="Upload a local file.",
        usage="ftpctl put --profile <name> [--overwrite] <local_path> <remote_path>",
        safety="[mutates-remote]",
        constraints="Refused if readonly=true (exit 7); confined under profile root.",
        examples="ftpctl put --profile prod ./upload.csv /incoming/upload.csv",
    ),
}


def _subparsers_for(parser: argparse.ArgumentParser) -> argparse._SubParsersAction[argparse.ArgumentParser] | None:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action
    return None


def _option_takes_value(action: argparse.Action) -> bool:
    if action.nargs == 0 or isinstance(action, _NO_ARG_ACTIONS):
        return False
    return True


def _resolve_target(
    tokens: list[str], parser: argparse.ArgumentParser
) -> tuple[tuple[str, ...], argparse.ArgumentParser]:
    """Walk argv tokens recursively against subparsers without confusing option values for subcommands."""
    cur = parser
    path: list[str] = []
    skip = 0
    for idx, tok in enumerate(tokens):
        if tok == "--":
            break
        if skip > 0:
            skip -= 1
            continue
        if tok in _HELP_FLAGS:
            continue
        if tok.startswith("-"):
            if "=" in tok or (not tok.startswith("--") and len(tok) > 2):
                continue
            opt_map = {opt: act for act in cur._actions for opt in act.option_strings}
            act = opt_map.get(tok)
            if act is not None and _option_takes_value(act):
                if act.nargs is None:
                    skip = 1
                elif isinstance(act.nargs, int):
                    skip = act.nargs
                elif act.nargs == "?" and idx + 1 < len(tokens) and not tokens[idx + 1].startswith("-"):
                    skip = 1
            continue
        sub = _subparsers_for(cur)
        if sub is not None and tok in sub.choices:
            path.append(tok)
            cur = sub.choices[tok]
        else:
            break
    return tuple(path), cur


def _extract_args_and_opts(parser: argparse.ArgumentParser) -> tuple[list[str], list[str]]:
    args_lines: list[str] = []
    opts_lines: list[str] = []
    for action in parser._actions:
        if isinstance(action, (argparse._SubParsersAction, argparse._HelpAction)):
            continue
        if not action.option_strings:
            label = str(action.metavar or action.dest)
            tags = ["optional" if action.nargs in ("?", "*") else "required"]
            if action.default not in (None, argparse.SUPPRESS):
                tags.append(f"default={action.default}")
            help_txt = action.help if action.help and action.help is not argparse.SUPPRESS else ""
            suffix = f" {help_txt}" if help_txt else ""
            args_lines.append(f"  {label:<30} [{', '.join(tags)}]{suffix}")
            continue
        if set(action.option_strings) <= _GLOBAL_OPTS:
            continue
        opt_str = "/".join(action.option_strings)
        if _option_takes_value(action):
            if action.choices:
                val = "<" + "|".join(str(c) for c in action.choices) + ">"
            elif action.metavar:
                val = f"<{action.metavar}>"
            else:
                val = f"<{(action.dest or 'val').upper()}>"
            opt_str = f"{opt_str} {val}"
        tags = ["required" if action.required else "optional"]
        if action.default not in (None, False, argparse.SUPPRESS):
            tags.append(f"default={action.default}")
        help_txt = action.help if action.help and action.help is not argparse.SUPPRESS else ""
        suffix = f" {help_txt}" if help_txt else ""
        opts_lines.append(f"  {opt_str:<30} [{', '.join(tags)}]{suffix}")
    return args_lines, opts_lines


def _render_group(spec: _GroupSpec, parser: argparse.ArgumentParser) -> str:
    lines = [
        f"NAME: {spec.name} — {spec.summary}",
        f"USAGE: {spec.usage}",
        "",
        "SUBCOMMANDS",
        *spec.subcommands,
    ]
    _, opts_lines = _extract_args_and_opts(parser)
    if opts_lines:
        lines.extend(["OPTIONS", *opts_lines])
    if spec.examples:
        lines.append(f"EXAMPLES: {spec.examples}")
    return "\n".join(lines) + "\n"


def _render_leaf(spec: _LeafSpec, parser: argparse.ArgumentParser) -> str:
    safety_line = f"SAFETY: {spec.safety}"
    if spec.constraints and spec.constraints.lower() != "none":
        safety_line += f" | CONSTRAINTS: {spec.constraints}"
    lines = [
        f"NAME: {spec.name} — {spec.summary}",
        f"USAGE: {spec.usage}",
        safety_line,
    ]
    args_lines, opts_lines = _extract_args_and_opts(parser)
    if args_lines:
        lines.extend(["ARGUMENTS", *args_lines])
    if opts_lines:
        lines.extend(["OPTIONS", *opts_lines])
    if spec.examples:
        lines.append(f"EXAMPLES: {spec.examples}")
    return "\n".join(lines) + "\n"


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
    for tok in head:
        if tok in direct:
            explicit = direct[tok]
            has_intent = True
        elif has_intent and tok in mods:
            explicit = mods[tok]
        elif tok in ("-h", "--help"):
            has_intent = True
    if not has_intent:
        return argv
    cmd_path, target_parser = _resolve_target(head, parser)
    mode = resolve_mode(explicit)
    if mode == "full":
        if not cmd_path:
            text = _ROOT_FULL
        elif cmd_path in _GROUPS:
            text = _render_group(_GROUPS[cmd_path], target_parser)
        elif cmd_path in _LEAVES:
            text = _render_leaf(_LEAVES[cmd_path], target_parser)
        else:
            text = _ROOT_FULL
        sys.stdout.write(text)
        raise SystemExit(0)
    target_parser.print_help()
    sys.stdout.write(f"\n{COMPACT_TIP}\n")
    raise SystemExit(0)
