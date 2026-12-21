# Contributing to patchsiblings

Bug reports, fixes and new detection cases are welcome.

## Dev setup

Python 3.11+.

```bash
git clone https://github.com/zwanski2019/patchsiblings
cd patchsiblings
python3 -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
```

## Before you open a PR

```bash
ruff check src tests
pytest -q
patchsiblings --help
```

CI runs the same lint and tests on Python 3.11, 3.12 and 3.13.

A new or changed pattern needs a test with one code sample it should match and one it should not.

## Where things live

| Path | What it does |
|---|---|
| `src/patchsiblings/miner.py` | Finds security-fix commits in git history |
| `src/patchsiblings/patterns.py` | Turns a fix diff into a bug pattern |
| `src/patchsiblings/report.py` | Text, JSON, Markdown, SARIF and Semgrep output |
| `src/patchsiblings/mcp_server.py` | MCP server |
| `skills/patchsiblings` | Claude Code skill |

## Ground rules

- One change per PR. Keep the diff small and say how you tested it.
- Tests and fixtures use placeholder targets (`example.com`, `acme`, documentation IP ranges). Never commit real program data, tokens or third-party output.
- Update `CHANGELOG.md` under a new "Unreleased" heading when behaviour or flags change.
- Security issues in patchsiblings itself go through [private vulnerability reporting](https://github.com/zwanski2019/patchsiblings/security/advisories/new), not public issues. See [SECURITY.md](SECURITY.md).

By contributing you agree that your work is released under the project's [MIT license](LICENSE).
