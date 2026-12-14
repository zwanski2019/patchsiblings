---
name: patchsiblings
description: Use for variant analysis on a codebase: learning from a project's own past security fixes (CVE/GHSA commits, overflow checks, unsafe API swaps) and finding the code that still has the same bug shape. Runs patchsiblings, then guides triage of each candidate into a confirmed finding or a discard.
---

# Variant analysis from a repo's own fixes

Maintainers fix the bug they were shown. The same mistake often sits in the next function.
patchsiblings reads the project's security fixes and turns each one into a pattern:

- `api_swap`: the fix replaced a call (`yaml.load` -> `yaml.safe_load`, `.innerHTML=` -> `.textContent=`)
- `arg_added`: the fix added a safety argument (`subprocess.run(cmd)` -> `subprocess.run(cmd, shell=False)`)
- `missing_guard`: the fix added a check before a sink (`if (n > SIZE_MAX / sizeof x)` before `malloc(n * sizeof x)`)
- `rhs_swap`: the same target now gets a safer value (`obj[k] = {}` -> `obj[k] = Object.create(null)`)

## Run

```bash
patchsiblings fixes owner/repo                    # what it considers security fixes
patchsiblings hunt owner/repo --md siblings.md   # learn + hunt at HEAD
patchsiblings hunt . --commit <sha>               # one fix you are studying (e.g. a fresh CVE)
patchsiblings hunt . --semgrep rules.yml          # keep the learned patterns as CI rules
```

## Triage every candidate

A sibling is a lead. For each one:

1. Open the file and read the whole function. Is the value bounded, sanitised or checked somewhere earlier?
2. Is the input attacker-controlled? Trace it back to an entry point (parser input, request, file, IPC).
3. Compare with the original fix. Does the same exploit precondition hold here?
4. Reproduce: adapt the regression test from the fix commit to hit the sibling. Use ASan/UBSan for C/C++.
5. Only a reproduced sibling is a finding. Report it privately (SECURITY.md, GitHub private reporting,
   the project's bug bounty), cite the original fix commit, and include the PoC and the patch.

Discard candidates where the check exists elsewhere, the input is trusted, or the shape matched by coincidence.
Write a one-line reason per discard so the next run doesn't spend time on it again.
