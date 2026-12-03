"""Tests for agent-grade rich --help / -h output in ftpctl."""

from __future__ import annotations

import re

import pytest

from ftpctl.cli import main

ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
BOX_RE = re.compile(r"[╭╰│├└]")


@pytest.mark.parametrize(
    "argv",
    [
        ["-h"],
        ["--help"],
        ["--help-full"],
        ["--help-compact"],
        ["--help", "--compact"],
        ["-h", "--concise"],
        ["--help", "--full"],
        ["profiles", "--help-full"],
        ["profiles", "add", "--help-full"],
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


def test_root_full_strict_sections(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--help-full"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert len(out.splitlines()) <= 60
    markers = ["NAME:", "USAGE:", "WORKFLOWS", "COMMANDS", "CONTRACT & GOTCHAS", "Exit codes:"]
    pos = [out.index(m) for m in markers]
    assert pos == sorted(pos)
    for field in ("req:", "flags:", "note:", "ex:"):
        assert field in out
    assert "FTPCTL_*" in out
    assert "RejectPolicy" in out


def test_profiles_group_full(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["profiles", "--help-full"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    markers = ["NAME: ftpctl profiles", "USAGE:", "\nSUBCOMMANDS\n", "add [mutates-local]", "\nOPTIONS\n", "EXAMPLES:"]
    pos = [out.index(m) for m in markers]
    assert pos == sorted(pos)
    assert "EXIT CODES:" not in out


@pytest.mark.parametrize(
    ("argv", "expected_name", "has_args"),
    [
        (["profiles", "add", "--help-full"], "NAME: ftpctl profiles add", False),
        (["--config", "path.toml", "profiles", "add", "--help-full"], "NAME: ftpctl profiles add", False),
        (["check", "--help-full"], "NAME: ftpctl check", False),
        (["ls", "--help-full"], "NAME: ftpctl ls", True),
        (["ls", "--profile", "prod", "--help-full"], "NAME: ftpctl ls", True),
        (["stat", "--help-full"], "NAME: ftpctl stat", True),
        (["get", "--help-full"], "NAME: ftpctl get", True),
        (["put", "--help-full"], "NAME: ftpctl put", True),
    ],
)
def test_leaf_full_sections_and_dedup(
    argv: list[str],
    expected_name: str,
    has_args: bool,
    capsys: pytest.CaptureFixture[str],
) -> None:
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 0
    out = capsys.readouterr().out
    markers = [expected_name, "USAGE:", "SAFETY:"]
    if has_args:
        markers.append("\nARGUMENTS\n")
    else:
        assert "\nARGUMENTS\n" not in out
    markers.extend(["\nOPTIONS\n", "EXAMPLES:"])
    pos = [out.index(m) for m in markers]
    assert pos == sorted(pos)
    assert "EXIT CODES:" not in out
    opts_section = out.split("\nOPTIONS\n", 1)[1].split("\nEXAMPLES:", 1)[0]
    for global_opt in ("--version", "--config", "--output", "-o", "--json", "--help"):
        assert not re.search(rf"(^|[\s/]){re.escape(global_opt)}([\s/]|$)", opts_section)


def test_option_value_not_confused_with_subcommand(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as exc:
        main(["--config", "profiles", "ls", "--help-full"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert out.startswith("NAME: ftpctl ls")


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
