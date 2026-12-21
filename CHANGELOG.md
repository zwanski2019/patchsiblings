# Changelog

## Unreleased

### Added

- CONTRIBUTING.md, issue forms, pull request template and a social preview image.

### Fixed

- Test files kept next to the code (`foo_test.go`, `foo_test.cc`, `test_foo.py`, `foo.test.ts`, `foo.spec.js`, `foo_spec.rb`, `FooTest.java`) are now ignored, both when learning patterns and when hunting. Before, they showed up as sibling candidates.

## 0.2.0 (2026-12-20)

### Added

- `--sarif FILE`: SARIF 2.1.0 output for GitHub code scanning.
- `--no-fail`: exit 0 even when candidates are found (for report-only CI).
- One-line install with `uvx` / `uv tool install` / `pipx`, straight from git.
- Copy-paste MCP setup for Claude Code, Claude Desktop, Cursor, Windsurf, VS Code, Codex and Gemini CLI.
- The Claude Code plugin now starts the MCP server too (plugin `.mcp.json`).
- `python -m patchsiblings` works.
- `server.json` for the official MCP Registry.
- Demo GIF recorded from real output, badges, SECURITY.md.

### Changed

- The MCP SDK is now a regular dependency, so `patchsiblings mcp` works right after install.

## 0.1.0 (2026-12-14)

First release. Learns bug patterns from a repo's own security fixes and finds unfixed siblings at HEAD. Text, Markdown and Semgrep output, MCP server and Claude Code skill.
