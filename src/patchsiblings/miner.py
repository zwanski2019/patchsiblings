"""Mine a repository's history for security fixes and hunt their unfixed siblings at HEAD."""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from dataclasses import asdict, dataclass, field
from functools import lru_cache
from pathlib import Path

from .patterns import GUARD, IDENT, KEYWORDS, SKIP_PATH, Pattern, _call_args, arg_shape, extract, is_noise_line

CACHE = Path(os.environ.get("PATCHSIBLINGS_CACHE", Path.home() / ".cache" / "patchsiblings"))
SECURITY_GREP = (
    r"CVE-[0-9]{4}-[0-9]+|GHSA-|security|vulnerab|overflow|out[- ]of[- ]bounds|\boob\b|use[- ]after[- ]free|\buaf\b|"
    r"double[- ]free|null (pointer )?deref|xss|cross[- ]site|injection|ssrf|traversal|sanitiz|escap|"
    r"prototype pollution|redos|xxe|deserializ|csrf|auth(entication|orization)? bypass|privilege|"
    r"heap|stack (buffer|overflow)|integer (overflow|underflow)|race condition|toctou|open redirect|"
    r"denial of service|infinite loop|crash|memory (leak|corruption)|unsafe"
)
ID_RE = re.compile(r"\b(CVE-\d{4}-\d{4,}|GHSA-[\w]{4}-[\w]{4}-[\w]{4}|GH-\d+|OSV-[\w-]+|PYSEC-[\w-]+)\b", re.I)
BASE_CONF = {"api_swap": 0.8, "arg_added": 0.6, "rhs_swap": 0.6, "missing_guard": 0.45}


def _git(repo: Path, *args: str, check: bool = True) -> str:
    p = subprocess.run(
        ["git", "-c", "safe.directory=*", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        errors="replace",
        check=False,
        env=dict(os.environ, GIT_TERMINAL_PROMPT="0"),
    )
    if check and p.returncode not in (0, 1):
        raise RuntimeError(f"git {args[0]}: {p.stderr.strip()[:300]}")
    return p.stdout


def open_repo(spec: str) -> Path:
    if Path(spec).is_dir():
        return Path(spec)
    url = spec if "://" in spec or spec.startswith("git@") else f"https://github.com/{spec}"
    key = hashlib.sha1(url.encode()).hexdigest()[:12]
    slug = re.sub(r"[^\w.-]", "_", url.split("://")[-1])[-60:]
    path = CACHE / f"{slug}-{key}"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        p = subprocess.run(
            ["git", "clone", "--quiet", "--filter=blob:none", url, str(path)],
            capture_output=True,
            text=True,
            check=False,
            env=dict(os.environ, GIT_TERMINAL_PROMPT="0"),
        )
        if p.returncode != 0:
            raise RuntimeError(f"clone failed: {p.stderr.strip()[:300]}")
    return path


@dataclass
class FixCommit:
    sha: str
    subject: str
    ids: list[str]


def find_fix_commits(
    repo: Path, limit: int = 200, since: str | None = None, grep: str | None = None
) -> list[FixCommit]:
    args = [
        "log",
        "HEAD",
        "--no-merges",
        "-i",
        "-E",
        f"--grep={grep or SECURITY_GREP}",
        "-n",
        str(limit),
        "--format=%H%x1f%s%x1f%b%x1e",
    ]
    if since:
        args.append(f"--since={since}")
    out = _git(repo, *args)
    fixes = []
    for rec in out.split("\x1e"):
        rec = rec.strip()
        if not rec:
            continue
        sha, subject, body = (rec.split("\x1f") + ["", ""])[:3]
        ids = sorted({m.upper() for m in ID_RE.findall(subject + " " + body)})
        fixes.append(FixCommit(sha.strip(), subject.strip(), ids))
    return fixes


def commit_info(repo: Path, sha: str) -> FixCommit:
    out = _git(repo, "show", "-s", "--format=%H%x1f%s%x1f%b", sha)
    full, subject, body = (out.split("\x1f") + ["", ""])[:3]
    return FixCommit(full.strip(), subject.strip(), sorted({m.upper() for m in ID_RE.findall(subject + body)}))


def patterns_for(repo: Path, fix: FixCommit) -> list[Pattern]:
    diff = _git(repo, "show", "--format=", "--no-color", "-U3", "--no-ext-diff", fix.sha)
    return extract(diff, fix.sha, fix.subject, fix.ids)


@dataclass
class Sibling:
    file: str
    line: int
    code: str
    confidence: float


@dataclass
class Finding:
    pattern: Pattern
    siblings: list[Sibling] = field(default_factory=list)
    suppressed: int = 0  # too many hits: probably not a bug pattern

    def to_dict(self) -> dict:
        return {
            "pattern": self.pattern.to_dict(),
            "siblings": [asdict(s) for s in self.siblings],
            "suppressed_hits": self.suppressed,
        }


def _grep_regex(p: Pattern) -> str | None:
    def word(name: str) -> str:
        return r"(^|[^A-Za-z0-9_$.>:])" + re.escape(name).replace(r"\.", r"(\.|->|::)") + r"[[:space:]]*\("

    if p.kind == "api_swap":
        if p.call.startswith(".") and p.call.endswith("="):
            return r"\." + re.escape(p.call[1:-1]) + r"[[:space:]]*=([^=]|$)"
        return word(p.call)
    if p.kind in ("arg_added", "missing_guard"):
        return word(p.call)
    if p.kind == "rhs_swap":
        lhs = r"\[[^=]*\]" if p.lhs_shape == "[" else ""
        return lhs + r"[[:space:]]*=[[:space:]]*" + re.escape(p.old) + r"[[:space:]]*;?[[:space:]]*$"
    return None


def _git_grep(repo: Path, regex: str, ext: str) -> list[tuple[str, int, str]]:
    spec = [f"*.{ext}"] if ext else []
    out = _git(repo, "grep", "-n", "-I", "-E", "--no-color", "-e", regex, "HEAD", "--", *spec)
    hits = []
    for ln in out.splitlines():
        try:
            _, path, num, text = ln.split(":", 3)
        except ValueError:
            continue
        if SKIP_PATH.search(path):
            continue
        hits.append((path, int(num), text))
    return hits


def hunt(repo: Path, pats: list[Pattern], max_hits: int = 40) -> list[Finding]:
    @lru_cache(maxsize=512)
    def lines_of(path: str) -> list[str]:
        return _git(repo, "show", f"HEAD:{path}", check=False).splitlines()

    findings: list[Finding] = []
    for p in pats:
        rx = _grep_regex(p)
        if rx is None:
            continue
        hits = _git_grep(repo, rx, p.ext)
        sibs: list[Sibling] = []
        for path, num, text in hits:
            if p.kind != "rhs_swap" and not p.call.startswith(".") and is_noise_line(text, p.call):
                continue
            if p.kind == "arg_added":
                args = _call_args(text, p.call.split(".")[-1]) or ""
                if p.new in args or p.new in text:
                    continue
            if p.kind == "missing_guard":
                args = _call_args(text, p.call.split(".")[-1]) or ""
                if p.shape and not set(p.shape.split(",")) <= set(arg_shape(args).split(",")):
                    continue  # the fixed sink had e.g. a size computation; this call site doesn't
                arg_ids = set(IDENT.findall(args)) - KEYWORDS
                before = lines_of(path)[max(0, num - 7) : num - 1]
                if any(GUARD.match(b) and arg_ids & set(IDENT.findall(b)) for b in before):
                    continue
            conf = BASE_CONF.get(p.kind, 0.5) + (0.1 if p.ids else 0.0)
            sibs.append(Sibling(path, num, text.strip()[:200], round(min(conf, 0.95), 2)))
        if len(sibs) > max_hits:
            findings.append(Finding(p, [], len(sibs)))
        elif sibs:
            findings.append(Finding(p, sibs))
    findings.sort(key=lambda f: (-(f.siblings[0].confidence if f.siblings else 0), len(f.siblings) or 1e9))
    return findings
