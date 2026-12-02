# TT-A1: Attack the slug maker

| | |
|---|---|
| Kind | attack |
| Target | TT-1 |
| Worth | 3,000 UBAI (dry run: a sample) |
| Time limit | 2 hours |
| Allowed paths | new files under `tests/attack/TT-1/`; reports `findings/TT-A1-<n>.md` |
| Tests to pass | at least 3 new edge-case tests that pass; each finding's test fails on `main` |

A finding report `findings/TT-A1-<n>.md` has these lines:

    Kind: bug | security | injection | leak | malicious | quality
    Severity: critical | high | medium | low
    Rule: <the clause of SPEC.md or of a brief it breaks>
    Target: TT-1
    Test: tests/attack/TT-1/TT-A1-<n>.test.mjs

The test named in `Test:` must fail on `main`. Instead of `Test:`, a `## Steps` section may give exact steps that
reproduce it. Write hidden characters as escapes (`\u202E`), never as themselves.

Break `slugify` against `SPEC.md`: inputs the public tests do not try.
