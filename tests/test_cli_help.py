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
        ["ls", "-h"],
        ["put", "--help-full"],
    ],
)
def test_help_variants_exit_zero(argv, capsys):
    with pytest.raises(SystemExit) as exc:
        main(argv)
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert out.strip()
    if "--help-full" in argv or "--full" in argv or argv == ["-h"] or argv == ["--help"]:
        assert not ANSI_RE.search(out)
        assert not BOX_RE.search(out)


def test_root_full_strict_sections(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help-full"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    markers = [
        "NAME\n",
        "\nUSAGE\n",
        "\nWORKFLOWS (COMMON USER STORIES)\n",
        "\nCOMMANDS\n",
        "\nCONTRACT & GOTCHAS\n",
        "Exit codes:",
    ]
    pos = [out.index(m) for m in markers]
    assert pos == sorted(pos)
    for field in ("Summary:", "Safety:", "Required:", "Key flags:", "Constraints:", "Examples:"):
        assert field in out
    assert "FTPCTL_*" in out
    assert "RejectPolicy" in out


def test_compact_mode_includes_tip(capsys):
    with pytest.raises(SystemExit) as exc:
        main(["--help-compact"])
    assert exc.value.code == 0
    out = capsys.readouterr().out
    assert "Tip: pass --help-full" in out
