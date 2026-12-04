# Commands, architecture, and module map for AI agents working on ftpctl.

## Build / test / run

```bash
uv sync        # .venv with locked deps
make check     # ruff + pytest + scripts/verify-cli (probe: "list widgets"; destructive probe: "profile remove demo")
uv run pytest -q
```

All tests pass offline — HTTP is mocked with httpx.MockTransport; never write tests that hit a real server.

## Architecture

1. `cli.py` — typer app; `main()` (the console entry) catches errors into the
   `{"error":{"code","message","hint"}}` stderr envelope; exit 0/1/2/3/4 documented in `--help`.
   The demo `list` is offline on purpose (verify-cli must pass without network/profiles).
2. `output.py` — `emit()` prints rows as table/csv/tsv/json (plain text, box-free); `fail()`
   prints the envelope for agents (non-TTY or `--json`), a plain line + hint for humans.
3. `config.py` — pydantic v2 Profile; 0600 JSON files under platformdirs dir (`FTPCTL_CONFIG_DIR`
   overrides); `config.toml` default; `resolve_profile()` precedence flag > env > default.
4. `client.py` — httpx factory (+socks), Bearer auth, tenacity retry on 429/502/503/504 and
   transport errors; `APIError` code "network" maps to exit 3.
5. `doctor.py` — status-only: first line `status: ok|missing`, `--json` single line; never "stale".

## Conventions

- stdout data only; delete superseded code instead of deprecating; keep every command within the
  documented exit codes and the secrets-never-in-flags rule.
- `edit`: pure line additions MUST use gap inserts (`PUT >N:` / `PUT <N:`) — bare `PUT N:` replaces
  line N and silently drops it (once clobbered `password = ...` lines in profiles.toml). Re-read after every edit.
- SFTP profiles need a `known_hosts` pin (RejectPolicy, no AutoAdd): use a dedicated file
  (e.g. `~/.config/ftpctl/known_hosts`), never touch `~/.ssh/known_hosts`. Passwords only via
  `${FTPCTL_*}` in username/password/host fields — other env prefixes are rejected.

## CLI Help Contract
- `-h` / `--help` is TTY-aware: non-TTY → plain-text `full` man-page (`--help-full`); TTY → `compact` (`--help-compact` / `--help --compact`). Override with `FTPCTL_HELP=full|compact`. `--help-json` emits machine-readable JSON at root and any subcommand/group.
- Recursive subcommand resolution walks `argparse` subparsers while skipping option values (e.g. `--config path.toml profiles add --help-full`).
- Strict `full` section order & budgets:
  - Root (`<=120` lines / `<=12000` chars): `NAME:` + `USAGE:` → `WORKFLOWS` → `COMMANDS` (2–3 line dense blocks: `<cmd> [<safety>] — <summary>`, `req:/flags:/note:`, `ex:`) → `CONTRACT & GOTCHAS` (`Exit codes:` with inline recovery hints).
  - Group (`profiles`, `<=80` lines / `<=6500` chars): `NAME:` + `USAGE:` → `OUTPUT:` → `ENV:` → `SUBCOMMANDS` → `OPTIONS` (if any) → `EXAMPLES:` (no duplicated root `EXIT CODES:`).
  - Leaf (`profiles add`, `check`, `ls`, `stat`, `get`, `put`, `<=55` lines / `<=4500` chars): `NAME:` + `USAGE:` → `SAFETY:` (`idempotent` where safe-to-retry, `| CONSTRAINTS:` if non-empty) → `OUTPUT:` (data-producing) → `ENV:` → `ARGUMENTS` (if any) → `OPTIONS` (auto-extracted, excluding `-h/--help/--help-json` and root globals `--version/--config/-o/--output/--json`) → `EXAMPLES:` (no duplicated root `EXIT CODES:`).
- Compact mode at any depth prints argparse help + `Tip: pass --help-full (or pipe) for full agent/man-page reference.`
- One block per command: every direct subcommand gets its own entry in root COMMANDS / group SUBCOMMANDS, generated from the command tree/metadata (never merged as `a / b`, never omitted).
- Any change adding/modifying commands, flags, workflows, or constraints MUST update `src/ftpctl/cli_help.py` with sanitized examples and pass `uv run pytest -q`.

## AI Rules Architecture
- `.agents/rules/` is a flat directory of relative symlinks pointing to nested `AGENTS.md` files as single sources of truth (no duplicated rule content).
- Nested `AGENTS.md` files include `trigger: glob` and `globs:` YAML frontmatter so Antigravity scopes them automatically when symlinked — do not remove this frontmatter.
- Every nested `AGENTS.md` (except root index and `vendored/`) needs a matching `.agents/rules/` symlink, `trigger: glob` + `globs:` frontmatter, and ≤12,000 chars per file including root — enforced by `tests/test_ai_rules.py`.
