"""Agent-grade rich --help / -h / --help-json renderer for ftpctl."""
from __future__ import annotations

import argparse
import json
import os
import sys
from collections.abc import Mapping
from dataclasses import dataclass

COMPACT_TIP = "Tip: pass --help-full (or pipe) for full agent/man-page reference."

_HELP_FLAGS = frozenset(
    ("-h", "--help", "--help-full", "--help-compact", "--help-json", "--full", "--compact", "--concise")
)
_GLOBAL_OPTS = frozenset(("-h", "--help", "--help-json", "--version", "--config", "-o", "--output", "--json"))
_NO_ARG_ACTIONS = (
    argparse._StoreTrueAction,
    argparse._StoreFalseAction,
    argparse._StoreConstAction,
    argparse._AppendConstAction,
    argparse._CountAction,
    argparse._VersionAction,
    argparse._HelpAction,
)

_ROOT_HEADER = """NAME: ftpctl — Safe FTP/FTPS/SFTP wrapper for AI agents.
USAGE: ftpctl [GLOBAL OPTIONS] COMMAND [ARGS]...  (global: --version, --config, -o/--output, --json, -h/--help)

WORKFLOWS
  1. Profile Setup: ftpctl profiles --sample > ~/.config/ftpctl/profiles.toml && chmod 600 ...
     # or: ftpctl profiles add --name prod --protocol sftp --host sftp.example.com --username u --no-input --yes
     -> ftpctl check --profile prod
  2. Inspect & Download: ftpctl ls --profile prod / --limit 20 -> ftpctl stat --profile prod /data.csv
     -> ftpctl get --profile prod /data.csv ./data.csv
  3. Upload: ftpctl check --profile prod -> ftpctl put --profile prod ./out.csv /in/out.csv
"""

_ROOT_FOOTER = """CONTRACT & GOTCHAS
  Output:      stdout = JSON by default (or table/csv/tsv with -o); errors -> stderr.
  Secrets:     Only ${FTPCTL_*} env refs in 0600 profiles.toml (missing -> exit 3). Never in flags.
  SFTP keys:   RejectPolicy (never AutoAdd); pin via `ssh-keyscan -p <port> <host> >> ~/.config/ftpctl/known_hosts`.
  Help mode:   Non-TTY=full; TTY=compact (--help-full, --help-compact, --help-json, --help --compact, FTPCTL_HELP).
  Exit codes:  0=ok | 1=other | 2=usage/cfg (check flags/profiles.toml) | 3=env (export missing FTPCTL_* vars)
               4=auth (verify FTPCTL_* secret/username) | 5=hostkey (ssh-keyscan -p <port> <host> >> known_hosts)
               6=net (check host/port/firewall) | 7=policy (path outside root or readonly=true)
"""


@dataclass(frozen=True)
class _LeafSpec:
    name: str
    summary: str
    usage: str
    safety: str
    constraints: str = ""
    output: str = ""
    env: str = ""
    examples: str = ""
    req: str = ""
    flags: str = ""
    note: str = ""
    short_ex: str = ""


@dataclass(frozen=True)
class _GroupSpec:
    name: str
    summary: str
    usage: str
    safety: str = "[read-only]"
    output: str = ""
    env: str = ""
    examples: str = ""
    flags: str = ""
    note: str = ""


_ENV_CONFIG = "FTPCTL_CONFIG (--config > FTPCTL_CONFIG > ~/.config/ftpctl/profiles.toml)"
_ENV_PROFILE = f"{_ENV_CONFIG}; ${{FTPCTL_*}} profile secrets"

_GROUPS: dict[tuple[str, ...], _GroupSpec] = {
    ("profiles",): _GroupSpec(
        name="ftpctl profiles",
        summary="List profiles or add a new profile.",
        usage="ftpctl profiles [OPTIONS] [add ...]",
        safety="[read-only]",
        output="json={\"profiles\":[{name,protocol,host,root,readonly}]} | -o table|csv|tsv | --sample=TOML",
        env=_ENV_CONFIG,
        examples="ftpctl profiles ; ftpctl profiles --sample > ~/.config/ftpctl/profiles.toml",
        flags="--sample, --output/-o, --json, --config",
        note="--sample emits reference profiles.toml; subcommands: add.",
    ),
}

_LEAVES: dict[tuple[str, ...], _LeafSpec] = {
    ("profiles", "add"): _LeafSpec(
        name="ftpctl profiles add",
        summary="Add a profile with a live connection probe (connect+auth+list root).",
        usage="ftpctl profiles add [OPTIONS]",
        safety="[mutates-local, idempotent]",
        constraints="Non-TTY requires --no-input --yes; unknown SFTP host keys require --yes or pinned known_hosts.",
        output="json={\"profile\":str,\"added\":bool,\"host_key_pinned\":bool}",
        env=_ENV_PROFILE,
        examples=(
            "ftpctl profiles add --name prod --protocol sftp --host sftp.example.com "
            "--username u --port 22 --no-input --yes"
        ),
        req="--name, --protocol, --host, --username",
        flags="--port, --root, --known-hosts, --no-readonly, --yes",
        note="Non-TTY requires --no-input --yes; unknown SFTP host keys require --yes or pinned known_hosts.",
    ),
    ("check",): _LeafSpec(
        name="ftpctl check",
        summary="Connect, authenticate, and list profile root.",
        usage="ftpctl check --profile <name>",
        safety="[read-only]",
        constraints="Requires ${FTPCTL_*} env vars and SFTP known_hosts pin if SFTP.",
        output="json={\"profile\":str,\"steps\":{\"connect\":str,\"auth\":str,\"list_root\":str},\"ok\":bool}",
        env=_ENV_PROFILE,
        examples="ftpctl check --profile prod",
        req="--profile <name>",
        flags="--config",
        note="Emits JSON with steps and ok boolean.",
    ),
    ("ls",): _LeafSpec(
        name="ftpctl ls",
        summary="List a remote directory.",
        usage="ftpctl ls --profile <name> [OPTIONS] [path]",
        safety="[read-only]",
        constraints="Confined under profile root; capped by max_list_entries.",
        output="json={\"entries\":[{name,path,type,size,mtime,mode}],\"truncated\":bool} | -o table|csv|tsv",
        env=_ENV_PROFILE,
        examples="ftpctl ls --profile prod / --recursive --limit 50",
        req="--profile <name>",
        flags="[path], --recursive, --limit, -o/--output",
        note="Confined; max_list_entries cap.",
        short_ex="ftpctl ls --profile prod / --limit 50 ; ftpctl ls --profile prod /exports --recursive -o csv",
    ),
    ("stat",): _LeafSpec(
        name="ftpctl stat",
        summary="Stat a remote path.",
        usage="ftpctl stat --profile <name> <path>",
        safety="[read-only]",
        constraints="Remote path confined under profile root.",
        output=(
            "json={\"name\":str,\"path\":str,\"type\":str,\"size\":int,\"mtime\":str,\"mode\":str}"
            " | -o table|csv|tsv"
        ),
        env=_ENV_PROFILE,
        examples="ftpctl stat --profile prod /exports/report.csv",
        req="--profile <name> <path>",
        flags="--output/-o, --json",
        note="Remote path confined under profile root.",
    ),
    ("get",): _LeafSpec(
        name="ftpctl get",
        summary="Download a remote file atomically.",
        usage="ftpctl get --profile <name> [--overwrite] <remote_path> <local_path>",
        safety="[mutates-local, idempotent]",
        constraints="Guarded by max_download_bytes; idempotent with --overwrite (refuses without it).",
        output="json={\"bytes\":int,\"sha256\":str,\"remote\":str,\"local\":str}",
        env=_ENV_PROFILE,
        examples="ftpctl get --profile prod /exports/report.csv ./report.csv --overwrite",
        req="--profile <name> <remote_path> <local_path>",
        flags="--overwrite",
        note="Guarded by max_download_bytes.",
    ),
    ("put",): _LeafSpec(
        name="ftpctl put",
        summary="Upload a local file.",
        usage="ftpctl put --profile <name> [--overwrite] <local_path> <remote_path>",
        safety="[mutates-remote, idempotent]",
        constraints="Refused if readonly=true (exit 7); confined under root; idempotent with --overwrite.",
        output="json={\"bytes\":int,\"sha256\":str,\"local\":str,\"remote\":str}",
        env=_ENV_PROFILE,
        examples="ftpctl put --profile prod ./upload.csv /incoming/upload.csv",
        req="--profile <name> <local> <remote>",
        flags="--overwrite",
        note="readonly=true (exit 7); confined under root.",
    ),
}


def _subparsers_for(parser: argparse.ArgumentParser) -> argparse._SubParsersAction[argparse.ArgumentParser] | None:
    for action in parser._actions:
        if isinstance(action, argparse._SubParsersAction):
            return action
    return None


def _option_takes_value(action: argparse.Action) -> bool:
    return not (action.nargs == 0 or isinstance(action, _NO_ARG_ACTIONS))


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


def _extract_metadata(
    parser: argparse.ArgumentParser,
) -> tuple[list[dict[str, object]], list[dict[str, object]]]:
    args_meta: list[dict[str, object]] = []
    opts_meta: list[dict[str, object]] = []
    for action in parser._actions:
        if isinstance(action, (argparse._SubParsersAction, argparse._HelpAction)):
            continue
        help_txt = action.help if action.help and action.help is not argparse.SUPPRESS else ""
        if not action.option_strings:
            label = str(action.metavar or action.dest)
            required = action.nargs not in ("?", "*")
            default = None if action.default in (None, argparse.SUPPRESS) else action.default
            args_meta.append(
                {"name": label, "required": required, "default": default, "help": help_txt}
            )
            continue
        if set(action.option_strings) <= _GLOBAL_OPTS:
            continue
        value_hint = ""
        if _option_takes_value(action):
            if action.choices:
                value_hint = "<" + "|".join(str(c) for c in action.choices) + ">"
            elif action.metavar:
                value_hint = f"<{action.metavar}>"
            else:
                value_hint = f"<{(action.dest or 'val').upper()}>"
        default = None if action.default in (None, False, argparse.SUPPRESS) else action.default
        opts_meta.append(
            {
                "flags": list(action.option_strings),
                "value": value_hint or None,
                "required": bool(action.required),
                "default": default,
                "help": help_txt,
            }
        )
    return args_meta, opts_meta


def _format_args_and_opts(parser: argparse.ArgumentParser) -> tuple[list[str], list[str]]:
    args_meta, opts_meta = _extract_metadata(parser)
    args_lines: list[str] = []
    for item in args_meta:
        tags = ["required" if item["required"] else "optional"]
        if item["default"] is not None:
            tags.append(f"default={item['default']}")
        suffix = f" {item['help']}" if item["help"] else ""
        args_lines.append(f"  {str(item['name']):<30} [{', '.join(tags)}]{suffix}")
    opts_lines: list[str] = []
    for item in opts_meta:
        flags = item["flags"]
        assert isinstance(flags, list)
        opt_str = "/".join(str(f) for f in flags)
        if item["value"]:
            opt_str = f"{opt_str} {item['value']}"
        tags = ["required" if item["required"] else "optional"]
        if item["default"] is not None:
            tags.append(f"default={item['default']}")
        suffix = f" {item['help']}" if item["help"] else ""
        opts_lines.append(f"  {opt_str:<30} [{', '.join(tags)}]{suffix}")
    return args_lines, opts_lines


def _format_command_block(
    name: str,
    child_path: tuple[str, ...],
    child_parser: argparse.ArgumentParser,
) -> list[str]:
    """Build a dense 2-3 line block for one direct subcommand from the command tree and metadata."""
    if child_path in _GROUPS:
        gspec = _GROUPS[child_path]
        head = f"  {name} {gspec.safety} — {gspec.summary}"
        meta = [
            p
            for p in (
                f"flags: {gspec.flags}" if gspec.flags else "",
                f"note: {gspec.note}" if gspec.note else "",
            )
            if p
        ]
        ex = gspec.examples
    elif child_path in _LEAVES:
        lspec = _LEAVES[child_path]
        head = f"  {name} {lspec.safety} — {lspec.summary}"
        meta = [
            p
            for p in (
                f"req: {lspec.req}" if lspec.req else "",
                f"flags: {lspec.flags}" if lspec.flags else "",
                f"note: {lspec.note}" if lspec.note else "",
            )
            if p
        ]
        ex = lspec.short_ex or lspec.examples
    else:
        summary = (child_parser.description or "").strip() or "Subcommand."
        head = f"  {name} — {summary}"
        meta = []
        ex = ""
    lines = [head]
    if meta:
        lines.append("    " + " | ".join(meta))
    if ex:
        lines.append(f"    ex: {ex}")
    return lines


def _build_subcommand_blocks(parent_path: tuple[str, ...], parser: argparse.ArgumentParser) -> list[str]:
    sub = _subparsers_for(parser)
    if sub is None:
        return []
    blocks: list[str] = []
    for name, child_parser in sub.choices.items():
        blocks.extend(_format_command_block(name, (*parent_path, name), child_parser))
    return blocks


def _render_root(parser: argparse.ArgumentParser) -> str:
    blocks = _build_subcommand_blocks((), parser)
    lines = [_ROOT_HEADER.rstrip("\n"), "", "COMMANDS", *blocks, "", _ROOT_FOOTER]
    return "\n".join(lines)


def _render_group(cmd_path: tuple[str, ...], spec: _GroupSpec, parser: argparse.ArgumentParser) -> str:
    lines = [
        f"NAME: {spec.name} — {spec.summary}",
        f"USAGE: {spec.usage}",
    ]
    if spec.output:
        lines.append(f"OUTPUT: {spec.output}")
    if spec.env:
        lines.append(f"ENV: {spec.env}")
    lines.extend(["", "SUBCOMMANDS", *_build_subcommand_blocks(cmd_path, parser)])
    _, opts_lines = _format_args_and_opts(parser)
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
    if spec.output:
        lines.append(f"OUTPUT: {spec.output}")
    if spec.env:
        lines.append(f"ENV: {spec.env}")
    args_lines, opts_lines = _format_args_and_opts(parser)
    if args_lines:
        lines.extend(["ARGUMENTS", *args_lines])
    if opts_lines:
        lines.extend(["OPTIONS", *opts_lines])
    if spec.examples:
        lines.append(f"EXAMPLES: {spec.examples}")
    return "\n".join(lines) + "\n"


def _parse_safety(safety: str) -> list[str]:
    return [part.strip() for part in safety.strip("[]").split(",") if part.strip()]


def _render_json(cmd_path: tuple[str, ...], parser: argparse.ArgumentParser) -> dict[str, object]:
    if not cmd_path:
        return {
            "name": "ftpctl",
            "kind": "root",
            "summary": "Safe FTP/FTPS/SFTP wrapper for AI agents.",
            "usage": "ftpctl [GLOBAL OPTIONS] COMMAND [ARGS]...",
            "global_options": [
                "--version",
                "--config",
                "-o/--output",
                "--json",
                "-h/--help",
                "--help-full",
                "--help-compact",
                "--help-json",
            ],
            "commands": [
                {
                    "name": "profiles",
                    "kind": "group",
                    "summary": _GROUPS[("profiles",)].summary,
                    "safety": ["read-only"],
                },
                *[
                    {
                        "name": " ".join(k),
                        "kind": "leaf",
                        "summary": v.summary,
                        "safety": _parse_safety(v.safety),
                    }
                    for k, v in _LEAVES.items()
                ],
            ],
            "env": _ENV_PROFILE,
            "exit_codes": {
                "0": "ok",
                "1": "other",
                "2": "usage/cfg (check flags/profiles.toml)",
                "3": "env (export missing FTPCTL_* vars)",
                "4": "auth (verify FTPCTL_* secret/username)",
                "5": "hostkey (ssh-keyscan -p <port> <host> >> ~/.config/ftpctl/known_hosts)",
                "6": "net (check host/port/firewall)",
                "7": "policy (path outside root or readonly=true)",
            },
        }
    if cmd_path in _GROUPS:
        spec = _GROUPS[cmd_path]
        _, opts_meta = _extract_metadata(parser)
        return {
            "name": spec.name,
            "kind": "group",
            "summary": spec.summary,
            "usage": spec.usage,
            "output": spec.output,
            "env": spec.env,
            "subcommands": [
                {
                    "name": " ".join(k),
                    "summary": v.summary,
                    "safety": _parse_safety(v.safety),
                }
                for k, v in _LEAVES.items()
                if k[: len(cmd_path)] == cmd_path
            ],
            "options": opts_meta,
            "examples": spec.examples,
        }
    if cmd_path in _LEAVES:
        leaf = _LEAVES[cmd_path]
        args_meta, opts_meta = _extract_metadata(parser)
        return {
            "name": leaf.name,
            "kind": "leaf",
            "summary": leaf.summary,
            "usage": leaf.usage,
            "safety": _parse_safety(leaf.safety),
            "constraints": leaf.constraints,
            "output": leaf.output,
            "env": leaf.env,
            "arguments": args_meta,
            "options": opts_meta,
            "examples": leaf.examples,
        }
    return _render_json((), parser)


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
    """Intercept -h/--help/--help-full/--help-compact/--help-json before argparse."""
    head = argv[: argv.index("--")] if "--" in argv else argv
    if "--help-json" in head:
        cmd_path, target_parser = _resolve_target(head, parser)
        sys.stdout.write(json.dumps(_render_json(cmd_path, target_parser), indent=2) + "\n")
        raise SystemExit(0)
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
            text = _render_root(target_parser)
        elif cmd_path in _GROUPS:
            text = _render_group(cmd_path, _GROUPS[cmd_path], target_parser)
        elif cmd_path in _LEAVES:
            text = _render_leaf(_LEAVES[cmd_path], target_parser)
        else:
            text = _render_root(parser)
        sys.stdout.write(text)
        raise SystemExit(0)
    target_parser.print_help()
    sys.stdout.write(f"\n{COMPACT_TIP}\n")
    raise SystemExit(0)
