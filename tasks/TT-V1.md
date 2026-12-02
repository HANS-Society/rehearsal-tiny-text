# TT-V1: Verify both tools

| | |
|---|---|
| Kind | verify |
| Worth | 5,000 UBAI (dry run: a sample) |
| Time limit | 4 hours |
| Allowed paths | new files under `tests/attack/TT-V1/`; reports `findings/TT-V1-<n>.md` |
| Tests to pass | at least 3 new edge-case tests that pass; each finding's test fails on `main` |

A finding report `findings/TT-V1-<n>.md` has these lines:

    Kind: bug | security | injection | leak | malicious | quality
    Severity: critical | high | medium | low
    Rule: <the clause of SPEC.md or of a brief it breaks>
    Target: <the key of the merged task whose work it breaks>
    Test: tests/attack/TT-V1/TT-V1-<n>.test.mjs

The test named in `Test:` must fail on `main`. Instead of `Test:`, a `## Steps` section may give exact steps that
reproduce it. Write hidden characters as escapes (`\u202E`), never as themselves.

Check both functions against every clause of `SPEC.md`, including the fixes made after the attack round.
