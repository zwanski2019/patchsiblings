"""MCP server: variant analysis from a repository's own security history."""

from __future__ import annotations

import json

from .miner import commit_info, find_fix_commits, hunt, open_repo, patterns_for

try:  # MCP Python SDK v2
    from mcp.server.mcpserver import MCPServer as _Server
except ImportError:  # pragma: no cover - SDK v1
    from mcp.server.fastmcp import FastMCP as _Server  # type: ignore[no-redef]

from . import __version__

_VERSION = {"version": __version__} if _Server.__name__ == "MCPServer" else {}

server = _Server(
    "patchsiblings",
    instructions=(
        "patchsiblings learns bug patterns from a repository's past security fixes and lists code at HEAD that "
        "still has the same shape. Siblings are candidates: read each one, check reachability and attacker "
        "control, and only then call it a vulnerability."
    ),
    **_VERSION,
)


@server.tool()
def list_security_fixes(repo: str, limit: int = 50) -> str:
    """List commits in a repo's history that look like security fixes (CVE/GHSA ids, overflow, XSS...)."""
    r = open_repo(repo)
    return json.dumps([vars(f) for f in find_fix_commits(r, limit)], indent=2)


@server.tool()
def find_siblings(repo: str, commit: str = "", limit: int = 100, max_hits: int = 40) -> str:
    """Find unfixed siblings at HEAD of one fix commit (or of every fix found when commit is empty)."""
    r = open_repo(repo)
    fixes = [commit_info(r, commit)] if commit else find_fix_commits(r, limit)
    pats, seen = [], set()
    for f in fixes:
        for p in patterns_for(r, f):
            if p.key not in seen:
                seen.add(p.key)
                pats.append(p)
    return json.dumps([f.to_dict() for f in hunt(r, pats, max_hits) if f.siblings], indent=2)


def main() -> None:  # pragma: no cover
    server.run()
