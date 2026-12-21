"""Turn a security fix diff into searchable bug patterns.

Four pattern kinds come out of a fix:

* ``api_swap``      - the fix replaced a dangerous call with a safe one
                      (strcpy -> strlcpy, yaml.load -> yaml.safe_load, innerHTML -> textContent)
* ``arg_added``     - the fix kept the call but added a safety argument/flag
                      (subprocess.run(cmd) -> subprocess.run(cmd, shell=False), LIBXML_NONET, escape=True)
* ``missing_guard`` - the fix added a check right before an unchanged sink call
                      (if (n >= sizeof buf) return; memcpy(buf, src, n))
* ``rhs_swap``      - the same left-hand side now gets a different value
                      (this.idx[k] = {}  ->  this.idx[k] = Object.create(null))

Each pattern is then hunted across the current tree: every other place that
still uses the old call, lacks the flag, lacks the guard or keeps the old value
is a sibling of the fixed bug.
"""

from __future__ import annotations

import difflib
import re
from dataclasses import asdict, dataclass, field

CALL = re.compile(r"(?<![\w$])((?:[A-Za-z_$][\w$]*(?:\.|->|::))*[A-Za-z_$][\w$]*)\s*\(")
MEMBER_SET = re.compile(r"\.([A-Za-z_$][\w$]*)\s*=(?!=)")
GUARD = re.compile(
    r"^\s*(?:\}?\s*(?:else\s+)?if\b|unless\b|guard\b|assert\b|(?:if|when)\s*\(|return\s+.*\bif\b|.*\?\s*.*:)"
)
IDENT = re.compile(r"[A-Za-z_$][\w$]*")
ASSIGN = re.compile(r"^(?P<lhs>[^=!<>]+?)\s*(?<![=!<>+\-*/%&|^])=(?!=)\s*(?P<rhs>.+?);?\s*$")

KEYWORDS = {
    "if",
    "for",
    "while",
    "switch",
    "return",
    "sizeof",
    "catch",
    "function",
    "elif",
    "else",
    "and",
    "or",
    "not",
    "typeof",
    "new",
    "await",
    "yield",
    "assert",
    "print",
    "printf",
    "len",
    "str",
    "int",
    "bool",
    "list",
    "dict",
    "set",
    "range",
    "isset",
    "empty",
    "defined",
    "array",
    "echo",
    "throw",
    "lambda",
    "def",
    "class",
    "match",
    "Some",
    "Ok",
    "Err",
    "Box",
    "vec",
    "format",
    "println",
    "panic",
    "unwrap",
    "expect",
    "self",
    "this",
    "super",
    "foreach",
    "using",
    "do",
    "case",
    "static_cast",
    "reinterpret_cast",
    "const_cast",
    "dynamic_cast",
    "free",
}
SKIP_PATH = re.compile(
    r"(^|/)(tests?|spec|__tests__|testdata|fixtures?|docs?|examples?)(/|$)|\.(md|rst|txt|json|lock|ya?ml|toml|cfg|ini)$|(^|/)(CHANGELOG|NEWS|UPGRADING)"
    # test files kept next to the code: foo_test.go, foo_test.cc, test_foo.py, foo.test.ts, foo.spec.js, foo_spec.rb, FooTest.java
    r"|_test\.\w+$|(^|/)test_[^/]*\.py$|\.(test|spec)\.[cm]?[jt]sx?$|_spec\.rb$|(?-i:Tests?)\.(java|kt|cs|swift)$",
    re.I,
)


@dataclass
class Pattern:
    kind: str
    call: str = ""  # sink call (arg_added, missing_guard) or old call (api_swap)
    new: str = ""  # new call (api_swap), added token (arg_added), new rhs (rhs_swap)
    old: str = ""  # old rhs (rhs_swap)
    lhs_shape: str = ""  # rhs_swap: '[' when the LHS indexes a map/array
    guard: str = ""  # missing_guard: the check the fix added
    shape: str = ""  # missing_guard/arg_added: features of the sink's arguments ("arith", "index")
    ext: str = ""  # file extension the fix touched
    commit: str = ""
    file: str = ""
    subject: str = ""
    ids: list[str] = field(default_factory=list)

    @property
    def key(self) -> tuple:
        return (self.kind, self.call, self.new, self.old, self.lhs_shape, self.ext)

    def describe(self) -> str:
        if self.kind == "api_swap":
            return f"{self.call}() replaced by {self.new}()"
        if self.kind == "arg_added":
            return f"{self.call}() now passes {self.new}"
        if self.kind == "missing_guard":
            return f"check added before {self.call}(): {self.guard}"
        return f"{self.lhs_shape or ''}... = {self.old}  ->  {self.new}"

    def to_dict(self) -> dict:
        d = asdict(self)
        d["description"] = self.describe()
        return d


COMMON_IDS = {
    "parser",
    "self",
    "this",
    "ctx",
    "context",
    "sizeof",
    "size_t",
    "int",
    "unsigned",
    "long",
    "char",
    "NULL",
    "null",
    "None",
    "nil",
    "true",
    "false",
    "True",
    "False",
    "s",
    "p",
    "i",
    "j",
    "n",
    "x",
}
ARITH = re.compile(r"[\w)\]]\s*(\*|\+|<<|-(?!>))\s*[\w(]")


def arg_shape(args: str) -> str:
    feats = []
    if ARITH.search(args):
        feats.append("arith")
    if "[" in args:
        feats.append("index")
    return ",".join(feats)


def is_noise_line(text: str, name: str) -> bool:
    """Comments, macro definitions and function definitions are not call sites."""
    t = text.strip()
    if t.startswith(("//", "/*", "*", "#", "--", "<!--")) and not t.startswith("#include"):
        return True
    code = re.split(r"//|/\*| # ", t, maxsplit=1)[0]
    if not re.search(re.escape(name.split(".")[-1]) + r"\s*\(", code):
        return True
    if re.match(
        r"^(def|function|func|fn|sub|static|public|private|protected|async)\b.*\b"
        + re.escape(name.split(".")[-1])
        + r"\s*\(",
        t,
    ):
        return True
    # C/C++ definition: unindented "name(" or "type name(" ending with "{" or ","
    if (
        not text[:1].isspace()
        and re.match(r"^[\w\s\*]*\b" + re.escape(name.split(".")[-1]) + r"\s*\(", text)
        and not text.rstrip().endswith(";")
    ):
        return True
    return False


def calls(line: str) -> list[str]:
    return [c for c in CALL.findall(line) if c.split(".")[-1].split("->")[-1].split("::")[-1] not in KEYWORDS]


def _call_args(line: str, name: str) -> str | None:
    i = line.find(name + "(")
    if i < 0:
        m = re.search(re.escape(name) + r"\s*\(", line)
        if not m:
            return None
        i = m.start()
    start = line.find("(", i)
    depth, j = 0, start
    while j < len(line):
        if line[j] in "([{":
            depth += 1
        elif line[j] in ")]}":
            depth -= 1
            if depth == 0:
                return line[start + 1 : j]
        j += 1
    return line[start + 1 :]


def _arg_tokens(args: str) -> set[str]:
    return {t.strip() for t in re.split(r"[,|]", args) if t.strip()}


@dataclass
class Hunk:
    removed: list[str] = field(default_factory=list)
    added: list[str] = field(default_factory=list)
    # (line, after_added_block) pairs of context lines in order
    seq: list[tuple[str, str]] = field(default_factory=list)  # ("+"|"-"|" ", text)


def parse_hunks(diff: str) -> dict[str, list[Hunk]]:
    files: dict[str, list[Hunk]] = {}
    path, cur = None, None
    for line in diff.splitlines():
        if line.startswith("diff --git "):
            m = re.match(r"diff --git a/(.+?) b/(.+)$", line)
            path = m.group(2) if m and not SKIP_PATH.search(m.group(2)) else None
            cur = None
            continue
        if path is None:
            continue
        if line.startswith("@@"):
            cur = Hunk()
            files.setdefault(path, []).append(cur)
            continue
        if cur is None or line.startswith(("+++", "---", "\\")):
            continue
        tag, body = line[:1], line[1:]
        if tag not in "+- ":
            continue
        cur.seq.append((tag, body))
        if tag == "+":
            cur.added.append(body)
        elif tag == "-":
            cur.removed.append(body)
    return files


def extract(diff: str, commit: str = "", subject: str = "", ids: list[str] | None = None) -> list[Pattern]:
    out: dict[tuple, Pattern] = {}
    for path, hunks in parse_hunks(diff).items():
        ext = path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""
        for h in hunks:
            for p in _from_hunk(h):
                p.ext, p.commit, p.file, p.subject, p.ids = ext, commit, path, subject, list(ids or [])
                out.setdefault(p.key, p)
    return list(out.values())


def _from_hunk(h: Hunk) -> list[Pattern]:
    pats: list[Pattern] = []
    rem_calls = {c for ln in h.removed for c in calls(ln)}
    add_calls = {c for ln in h.added for c in calls(ln)}
    removed_text = "\n".join(h.removed)
    added_text = "\n".join(h.added)

    # api_swap: paired lines where one call disappears and another appears
    for r, a in zip(h.removed, h.added, strict=False):
        rc, ac = set(calls(r)) - add_calls, set(calls(a)) - rem_calls
        if len(rc) == 1 and len(ac) == 1:
            old, new = rc.pop(), ac.pop()
            # Same line shape with only the callee changed, otherwise it is a refactor, not a swap.
            same_shape = difflib.SequenceMatcher(None, r.replace(old, "F"), a.replace(new, "F")).ratio() >= 0.75
            if old != new and old.split(".")[-1] != new.split(".")[-1] and same_shape:
                pats.append(Pattern("api_swap", call=old, new=new))
        rm, am = (
            set(MEMBER_SET.findall(r)) - set(MEMBER_SET.findall(added_text)),
            set(MEMBER_SET.findall(a)) - set(MEMBER_SET.findall(removed_text)),
        )
        if len(rm) == 1 and len(am) == 1:
            pats.append(Pattern("api_swap", call="." + rm.pop() + "=", new="." + am.pop() + "="))

    # arg_added: same call on a paired line, new argument token
    for r, a in zip(h.removed, h.added, strict=False):
        for c in set(calls(r)) & set(calls(a)):
            ra, aa = _call_args(r, c), _call_args(a, c)
            if ra is None or aa is None:
                continue
            old_toks, new_toks = _arg_tokens(ra), _arg_tokens(aa)
            if not old_toks <= new_toks:
                continue  # arguments were changed, not added
            for t in new_toks - old_toks:
                if (
                    3 <= len(t) <= 40
                    and not t.isdigit()
                    and IDENT.search(t)
                    and not re.search(r"['\"`\s]", t.split("=")[-1])
                ):
                    pats.append(Pattern("arg_added", call=c, new=t))

    # rhs_swap: same LHS, different RHS
    for r, a in zip(h.removed, h.added, strict=False):
        mr, ma = ASSIGN.match(r.strip()), ASSIGN.match(a.strip())
        if mr and ma and mr.group("lhs").strip() == ma.group("lhs").strip():
            old, new = mr.group("rhs").strip(), ma.group("rhs").strip()
            if old != new and len(old) <= 40 and not old.startswith(("'", '"', "`")) and not old[:1].isdigit():
                shape = "[" if "[" in mr.group("lhs") else ""
                pats.append(Pattern("rhs_swap", old=old, new=new, lhs_shape=shape))

    # missing_guard: a block of '+' guard lines directly followed by an unchanged line with a call
    seq = h.seq
    for i, (tag, body) in enumerate(seq):
        if tag != "+" or not GUARD.match(body):
            continue
        j = i + 1
        while j < len(seq) and seq[j][0] == "+":
            j += 1
        if j < len(seq) and seq[j][0] == " ":
            for c in calls(seq[j][1]):
                guard_ids = set(IDENT.findall(body)) - KEYWORDS
                args = _call_args(seq[j][1], c) or ""
                shared = (guard_ids & set(IDENT.findall(args))) - COMMON_IDS
                if shared:
                    pats.append(Pattern("missing_guard", call=c, guard=body.strip()[:120], shape=arg_shape(args)))
    return pats
