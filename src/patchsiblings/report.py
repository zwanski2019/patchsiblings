"""Output: text, markdown and Semgrep rules."""

from __future__ import annotations

import hashlib
import json

from .miner import Finding

LANG_BY_EXT = {
    "py": "python",
    "js": "javascript",
    "mjs": "javascript",
    "cjs": "javascript",
    "ts": "typescript",
    "tsx": "typescript",
    "go": "go",
    "java": "java",
    "rb": "ruby",
    "php": "php",
    "c": "c",
    "h": "c",
    "cc": "cpp",
    "cpp": "cpp",
    "hpp": "cpp",
    "rs": "rust",
    "cs": "csharp",
    "kt": "kotlin",
    "swift": "swift",
}


def text(findings: list[Finding], repo: str) -> str:
    lines = [f"patchsiblings: {repo}", ""]
    real = [f for f in findings if f.siblings]
    for f in real:
        p = f.pattern
        ids = f" [{', '.join(p.ids)}]" if p.ids else ""
        lines.append(f"## {p.kind}: {p.describe()}{ids}")
        lines.append(f"   from {p.commit[:12]} {p.subject[:80]}  ({p.file})")
        for s in f.siblings:
            lines.append(f"   {s.confidence:.2f}  {s.file}:{s.line}  {s.code[:110]}")
        lines.append("")
    noisy = [f for f in findings if not f.siblings and f.suppressed]
    if noisy:
        lines.append(f"{len(noisy)} pattern(s) suppressed as too common (use --max-hits to see them)")
    n = sum(len(f.siblings) for f in real)
    lines.append(f"{n} sibling candidate(s) from {len(real)} pattern(s)" if n else "no unfixed siblings found")
    return "\n".join(lines)


def markdown(findings: list[Finding], repo: str) -> str:
    out = [f"# patchsiblings report: {repo}", ""]
    for f in (f for f in findings if f.siblings):
        p = f.pattern
        out += [
            f"## `{p.kind}`: {p.describe()}",
            "",
            f"Learned from `{p.commit[:12]}` {p.subject} {' '.join(p.ids)} in `{p.file}`",
            "",
            "| confidence | location | code |",
            "|---|---|---|",
        ]
        for s in f.siblings:
            code = s.code[:100].replace("|", "\\|")
            out.append(f"| {s.confidence:.2f} | `{s.file}:{s.line}` | `{code}` |")
        out.append("")
    return "\n".join(out)


def semgrep(findings: list[Finding]) -> str:
    """Semgrep rules (regex-based) so the pattern keeps guarding the codebase in CI."""
    from .miner import _grep_regex

    rules = []
    for f in findings:
        p = f.pattern
        if p.kind not in ("api_swap", "rhs_swap"):
            continue
        rx = _grep_regex(p)
        if not rx:
            continue
        rx = rx.replace("[[:space:]]", r"\s")
        rules.append(
            {
                "id": f"patchsiblings-{p.kind}-{p.commit[:8]}-{hashlib.sha1(repr(p.key).encode()).hexdigest()[:6]}",
                "message": f"Sibling of security fix {p.commit[:12]} ({', '.join(p.ids) or p.subject[:60]}): {p.describe()}",
                "severity": "WARNING",
                "languages": ["generic"],
                "paths": {"include": [f"*.{p.ext}"]} if p.ext else {},
                "pattern-regex": rx,
                "metadata": {"source_commit": p.commit, "ids": p.ids, "language_hint": LANG_BY_EXT.get(p.ext, p.ext)},
            }
        )
    # JSON is valid YAML; avoids a PyYAML dependency.
    return json.dumps({"rules": rules}, indent=2)


def sarif(findings: list[Finding], tool_version: str = "") -> str:
    """SARIF 2.1.0, for GitHub code scanning (upload-sarif) and most IDEs."""
    rules, results, seen = [], [], {}
    for f in findings:
        if not f.siblings:
            continue
        p = f.pattern
        rid = f"{p.kind}/{hashlib.sha1(repr(p.key).encode()).hexdigest()[:8]}"
        if rid not in seen:
            seen[rid] = len(rules)
            rules.append(
                {
                    "id": rid,
                    "name": p.kind,
                    "shortDescription": {"text": p.describe()[:200]},
                    "fullDescription": {
                        "text": f"Learned from security fix {p.commit[:12]} "
                        f"({', '.join(p.ids) or p.subject[:80]}) in {p.file}"
                    },
                    "properties": {"tags": ["security", "variant-analysis"], "source_commit": p.commit, "ids": p.ids},
                }
            )
        for s in f.siblings:
            results.append(
                {
                    "ruleId": rid,
                    "ruleIndex": seen[rid],
                    "level": "warning" if s.confidence >= 0.6 else "note",
                    "message": {"text": f"Possible unfixed sibling of {p.commit[:12]}: {p.describe()}"},
                    "locations": [
                        {
                            "physicalLocation": {
                                "artifactLocation": {"uri": s.file},
                                "region": {"startLine": s.line, "snippet": {"text": s.code}},
                            }
                        }
                    ],
                    "properties": {"confidence": s.confidence},
                }
            )
    doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "patchsiblings",
                        "version": tool_version,
                        "informationUri": "https://github.com/zwanski2019/patchsiblings",
                        "rules": rules,
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(doc, indent=2)
