"""patchsiblings command line."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .miner import commit_info, find_fix_commits, hunt, open_repo, patterns_for
from .report import markdown, sarif, semgrep, text


def _collect(a):
    repo = open_repo(a.repo)
    fixes = [commit_info(repo, c) for c in a.commit] if a.commit else find_fix_commits(repo, a.limit, a.since, a.grep)
    pats, seen = [], set()
    for f in fixes:
        for p in patterns_for(repo, f):
            if p.key not in seen:
                seen.add(p.key)
                pats.append(p)
    return repo, fixes, pats


def cmd_hunt(a) -> int:
    repo, fixes, pats = _collect(a)
    if not a.quiet:
        print(f"  .. {len(fixes)} fix commit(s), {len(pats)} pattern(s)", file=sys.stderr)
    findings = hunt(repo, pats, a.max_hits)
    if a.json:
        print(json.dumps([f.to_dict() for f in findings], indent=2))
    else:
        print(text(findings, a.repo))
    if a.md:
        Path(a.md).write_text(markdown(findings, a.repo))
    if a.semgrep:
        Path(a.semgrep).write_text(semgrep(findings))
    if a.sarif:
        Path(a.sarif).write_text(sarif(findings, __version__))
    if a.no_fail:
        return 0
    return 1 if any(f.siblings for f in findings) else 0


def cmd_fixes(a) -> int:
    repo = open_repo(a.repo)
    for f in find_fix_commits(repo, a.limit, a.since, a.grep):
        print(f"{f.sha[:12]}  {' '.join(f.ids):28}  {f.subject[:90]}")
    return 0


def cmd_patterns(a) -> int:
    repo, _, pats = _collect(a)
    for p in pats:
        print(f"{p.commit[:12]}  {p.kind:14} {p.describe()}  ({p.file})")
    return 0


def cmd_mcp(a) -> int:
    from .mcp_server import main

    main()
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="patchsiblings",
        description="Learn bug patterns from a repo's own security fixes and find the siblings still unfixed at HEAD.",
    )
    p.add_argument("--version", action="version", version=f"patchsiblings {__version__}")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(s):
        s.add_argument("repo", help="local path, owner/repo, or git URL")
        s.add_argument("--commit", action="append", help="learn from this fix commit only (repeatable)")
        s.add_argument("--limit", type=int, default=200, help="max fix commits to mine (default 200)")
        s.add_argument("--since", help='only fixes after this date, e.g. "2 years ago"')
        s.add_argument("--grep", help="custom regex for fix commit messages")

    s = sub.add_parser("hunt", help="mine fixes and list unfixed siblings at HEAD")
    common(s)
    s.add_argument("--max-hits", type=int, default=25, help="suppress patterns with more hits (noise)")
    s.add_argument("--json", action="store_true")
    s.add_argument("--md", help="write a markdown report")
    s.add_argument("--semgrep", help="write Semgrep rules learned from the fixes")
    s.add_argument("--sarif", help="write SARIF for GitHub code scanning")
    s.add_argument("-q", "--quiet", action="store_true")
    s.add_argument("--no-fail", action="store_true", help="exit 0 even when candidates are found (CI reporting)")
    s.set_defaults(fn=cmd_hunt)

    s = sub.add_parser("fixes", help="list the security fix commits found in history")
    common(s)
    s.set_defaults(fn=cmd_fixes)

    s = sub.add_parser("patterns", help="show the patterns learned from the fixes")
    common(s)
    s.set_defaults(fn=cmd_patterns)

    sub.add_parser("mcp", help="run the MCP server (stdio)").set_defaults(fn=cmd_mcp)
    return p


def main(argv: list[str] | None = None) -> int:
    a = build_parser().parse_args(argv)
    try:
        return a.fn(a)
    except RuntimeError as e:
        print(f"patchsiblings: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
