"""Tests for agent-grade rich --help / -h / --help-json output in ftpctl."""

from __future__ import annotations

import argparse
import json
import re

import pytest

from ftpctl.cli import build_parser, main

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
BOX_RE = re.compile(r"[╭╰│├└]")


@pytest.mark.parametrize(
    "argv",
    [
        ["-h"],
        ["--help"],
        ["--help-full"],
        ["--help-compact"],
        ["--help-json"],
        ["--help", "--compact"],
        ["-h", "--concise"],
        ["--help", "--full"],
        ["profiles", "--help-full"],
        ["profiles", "--help-json"],
        ["profiles", "add", "--help-full"],
        ["profiles", "add", "--help-json"],
        ["ls", "-h"],
        ["stat", "--help-full"],
        ["get", "--help-full"],
        ["put", "--help-full"],
        ["check", "--help-full"],
    ],
)
def test_help_variants_exit_zero(argv: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert out.strip()
    if "--help-compact" not in argv and "--compact" not in argv and "--concise" not in argv:
        assert not ANSI_RE.search(out)
        assert not BOX_RE.search(out)


def test_root_full_strict_sections_and_budget(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help-full"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert len(out.splitlines()) <= 120
    assert len(out) <= 12000
    markers = ["NAME:", "USAGE:", "WORKFLOWS", "COMMANDS", "CONTRACT & GOTCHAS", "Exit codes:"]
    pos = [out.index(m) for m in markers]
    assert pos == sorted(pos)
    for field in ("req:", "flags:", "note:", "ex:"):
        assert field in out
    assert "FTPCTL_*" in out
    assert "RejectPolicy" in out
    assert "export missing FTPCTL_* vars" in out
    assert "ssh-keyscan" in out


def test_profiles_group_full_and_budget(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["profiles", "--help-full"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert len(out.splitlines()) <= 80
    assert len(out) <= 6500
    markers = [
        "NAME: ftpctl profiles",
        "USAGE:",
        "OUTPUT:",
        "ENV:",
        "\nSUBCOMMANDS\n",
        "add [mutates-local, idempotent]",
        "\nOPTIONS\n",
        "EXAMPLES:",
    ]
    pos = [out.index(m) for m in markers]
    assert pos == sorted(pos)
    assert "EXIT CODES:" not in out


@pytest.mark.parametrize(
    ("argv", "expected_name", "has_args", "expect_output", "expect_idempotent"),
    [
        (["profiles", "add", "--help-full"], "NAME: ftpctl profiles add", False, True, True),
        (["--config", "path.toml", "profiles", "add", "--help-full"], "NAME: ftpctl profiles add", False, True, True),
        (["check", "--help-full"], "NAME: ftpctl check", False, True, False),
        (["ls", "--help-full"], "NAME: ftpctl ls", True, True, False),
        (["ls", "--profile", "prod", "--help-full"], "NAME: ftpctl ls", True, True, False),
        (["stat", "--help-full"], "NAME: ftpctl stat", True, True, False),
        (["get", "--help-full"], "NAME: ftpctl get", True, True, True),
        (["put", "--help-full"], "NAME: ftpctl put", True, True, True),
    ],
)
def test_leaf_full_sections_budget_and_dedup(
    argv: list[str],
    expected_name: str,
    has_args: bool,
    expect_output: bool,
    expect_idempotent: bool,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert len(out.splitlines()) <= 55
    assert len(out) <= 4500
    markers = [expected_name, "USAGE:", "SAFETY:"]
    if expect_output:
        markers.append("OUTPUT:")
    markers.append("ENV:")
    if has_args:
        markers.append("\nARGUMENTS\n")
    else:
        assert "\nARGUMENTS\n" not in out
    markers.extend(["\nOPTIONS\n", "EXAMPLES:"])
    pos = [out.index(m) for m in markers]
    assert pos == sorted(pos)
    safety_line = next(line for line in out.splitlines() if line.startswith("SAFETY:"))
    if expect_idempotent:
        assert "idempotent" in safety_line
    else:
        assert "idempotent" not in safety_line
    assert "EXIT CODES:" not in out
    opts_section = out.split("\nOPTIONS\n", 1)[1].split("\nEXAMPLES:", 1)[0]
    for global_opt in ("--version", "--config", "--output", "-o", "--json", "--help", "--help-json"):
        assert not re.search(rf"(^|[\s/]){re.escape(global_opt)}([\s/]|$)", opts_section)


def test_option_value_not_confused_with_subcommand(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--config", "profiles", "ls", "--help-full"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert out.startswith("NAME: ftpctl ls")


@pytest.mark.parametrize(
    ("argv", "expected_name", "expected_kind"),
    [
        (["--help-json"], "ftpctl", "root"),
        (["profiles", "--help-json"], "ftpctl profiles", "group"),
        (["profiles", "add", "--help-json"], "ftpctl profiles add", "leaf"),
        (["check", "--help-json"], "ftpctl check", "leaf"),
        (["ls", "--help-json"], "ftpctl ls", "leaf"),
        (["stat", "--help-json"], "ftpctl stat", "leaf"),
        (["get", "--help-json"], "ftpctl get", "leaf"),
        (["put", "--help-json"], "ftpctl put", "leaf"),
    ],
)
def test_help_json_at_all_depths(
    argv: list[str],
    expected_name: str,
    expected_kind: str,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 0
    captured = capsys.readouterr()
    assert captured.err == ""
    assert not ANSI_RE.search(captured.out)
    payload = json.loads(captured.out)
    assert payload["name"] == expected_name
    assert payload["kind"] == expected_kind
    if expected_kind == "leaf":
        assert isinstance(payload["safety"], list) and payload["safety"]
        assert payload["env"]
        assert payload["output"]


@pytest.mark.parametrize(
    ("argv", "expected_prog"),
    [
        (["--help-compact"], "usage: ftpctl "),
        (["profiles", "--help-compact"], "usage: ftpctl profiles "),
        (["profiles", "add", "--help-compact"], "usage: ftpctl profiles add "),
        (["ls", "--help", "--compact"], "usage: ftpctl ls "),
    ],
)
def test_compact_mode_at_any_depth(
    argv: list[str], expected_prog: str, capsys: pytest.CaptureFixture[str]
) -> None:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert expected_prog in out
    assert "Tip: pass --help-full" in out


def _extract_section(text: str, heading: str) -> str:
    lines = text.splitlines()
    collecting = False
    out: list[str] = []
    for line in lines:
        if line.strip() == heading:
            collecting = True
            continue
        if collecting:
            if line and not line.startswith(" ") and line[0].isupper():
                break
            out.append(line)
    return "\n".join(out)


def test_one_block_per_command_recursive(capsys: pytest.CaptureFixture[str]) -> None:
    merged_re = re.compile(r"^  (?:\S+ )*[\w-]+ / [\w-]+", re.MULTILINE)

    def check_node(parser: argparse.ArgumentParser, prefix: tuple[str, ...]) -> None:
        sub_action = next(
            (a for a in parser._actions if isinstance(a, argparse._SubParsersAction)),
            None,
        )
        if sub_action is None:
            return
        with pytest.raises(SystemExit) as exc:
            main([*prefix, "--help-full"])
        assert exc.value.code == 0
        out = capsys.readouterr().out
        heading = "COMMANDS" if not prefix else "SUBCOMMANDS"
        section = _extract_section(out, heading)
        assert not merged_re.search(section), f"merged entry in {prefix or ('root',)}: {section}"
        for name, child in sub_action.choices.items():
            entry_re = re.compile(rf"^  (?:\S+ )*{re.escape(name)} [\[(—]", re.MULTILINE)
            assert entry_re.search(section), f"missing '{name}' in {prefix or ('root',)} {heading}"
            check_node(child, (*prefix, name))

    check_node(build_parser(), ())
