# patchsiblings

**Variant analysis from a repository's own security history.** patchsiblings reads every commit that looks like a security fix (CVE/GHSA ids, overflow, XSS, injection, UAF...). It turns each diff into a bug pattern, then lists the code at HEAD that still has the same shape: the fixed bug's unfixed siblings.

Maintainers fix the instance they were shown. The same mistake often lives in the next function, the sister module or the CLI tool next to the library. Big teams do this by hand with CodeQL. patchsiblings does the first pass automatically, for any language, using nothing but git.

```
$ patchsiblings hunt .
## api_swap: yaml.load() replaced by yaml.safe_load() [CVE-2099-0001]
   from 3f2a9c1e7b4d Fix unsafe YAML deserialization (CVE-2099-0001)  (app.py)
   0.90  app.py:10  return yaml.load(raw)

## arg_added: subprocess.run() now passes shell=False [CVE-2099-0001]
   from 3f2a9c1e7b4d Fix unsafe YAML deserialization (CVE-2099-0001)  (app.py)
   0.70  app.py:18  subprocess.run(cmd)

2 sibling candidate(s) from 2 pattern(s)
```

## The four patterns

| pattern | the fix did | a sibling is |
|---|---|---|
| `api_swap` | replaced a call or property (`strcpy`→`strlcpy`, `yaml.load`→`yaml.safe_load`, `.innerHTML=`→`.textContent=`) | any remaining use of the old one |
| `arg_added` | kept the call, added a safety argument (`shell=False`, `LIBXML_NONET`, `escape=True`) | the same call without it |
| `missing_guard` | added a check right before a sink (`if (n > SIZE_MAX / sizeof x)` before `malloc(n * sizeof x)`) | the same sink, with the same argument shape (size arithmetic, indexing), and no check in the lines before it |
| `rhs_swap` | changed the value assigned to the same target (`idx[k] = {}`→`Object.create(null)`) | other targets still assigned the old value |

Noise control is built in. Refactors aren't counted as swaps, arguments that changed rather than were added are ignored, and comments, macro definitions and function definitions are skipped. Tests, docs and changelogs are excluded, and patterns with too many hits are suppressed (`--max-hits`). Candidates learned from CVE-tagged fixes rank higher.

On a real C codebase (libexpat, 120 fix commits) it narrows 120 fixes to a few size-arithmetic allocation sites that sit next to the overflow checks the maintainers added elsewhere. That's a short list to read by hand, not a dump.

## Install

```bash
pipx install "git+https://github.com/zwanski2019/patchsiblings"
pipx inject patchsiblings mcp     # optional, for `patchsiblings mcp`
```

It needs only Python 3.11+ and git. Remote repos are cloned partially (`--filter=blob:none`) into `~/.cache/patchsiblings`.

## Use

```bash
patchsiblings fixes owner/repo                         # the security fixes it found in history
patchsiblings patterns owner/repo                      # what it learned from them
patchsiblings hunt owner/repo --md siblings.md         # siblings at HEAD
patchsiblings hunt . --commit <sha>                    # learn from one fix (a fresh CVE you are studying)
patchsiblings hunt . --since "2 years ago" --limit 500
patchsiblings hunt . --grep "sanitiz|escape"           # your own definition of a fix commit
patchsiblings hunt . --semgrep rules.yml --json        # Semgrep rules so the pattern keeps guarding CI
```

`hunt` exits 1 when it finds candidates.

### MCP and Claude Code

`patchsiblings mcp` exposes `list_security_fixes` and `find_siblings` to any MCP client. The repo is also a Claude Code plugin whose skill walks the agent through triage: reachability, attacker control, reproduction, then private reporting.

```
/plugin marketplace add zwanski2019/patchsiblings
/plugin install patchsiblings@patchsiblings
```

## How it compares

- **CodeQL / Semgrep variant analysis**: precise, but you write the query by hand for each bug. patchsiblings writes the first pass for you from the fix itself, and exports Semgrep rules.
- **Autogrep and research systems** learn rules from large patch datasets. patchsiblings learns from *this* repo's history and hunts in *this* repo at HEAD, where siblings are most likely.

## Limits

- Pattern extraction is line-based and language-agnostic. It won't follow data flow. Treat every sibling as a lead and confirm it by reading and reproducing.
- Fixes that rework logic across many lines without a recognisable swap, flag or guard produce no pattern.

## License

MIT © Mohamed Zwanski ([@zwanski2019](https://github.com/zwanski2019))

## Safe triage workflow

patchsiblings reports code-shape candidates, not confirmed vulnerabilities. Review each match in context, check whether the path is reachable, determine whether untrusted input can influence it, and verify the relevant preconditions. Use a local checkout or an authorized assessment environment. Do not publish unverified findings or sensitive source excerpts from private repositories.

## Contributing

Contributions are welcome, especially new regression fixtures, language-specific false-positive reductions, and improvements to exported Semgrep rules. Include the vulnerable/fixed code shape, a minimal repository fixture, expected candidate output, and tests. Keep private advisories and proprietary code out of public issues.

## Project discovery

**Suggested GitHub topics:** variant-analysis, security-research, code-audit, semgrep, mcp, python

For issues, include a minimal reproduction, expected versus actual behavior, relevant version information, and sanitized evidence. Please read the license before reuse or redistribution.
