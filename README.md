# ⛓️ Chainguard Check

A **Check** for the Checkmate AI-security hackathon: it catches the two most
common coding-agent mistakes **before they reach `main`** —

1. **secret-leak** — hardcoded API keys / tokens / private keys added in a diff
   (evidence is redacted in output; placeholders and `os.environ[...]` pass).
2. **test-guard** — agents making CI green by deleting assertions, adding
   `skip`/`xfail`, deleting test files, or changing production code with no
   test change (warning; `--strict` makes warnings fail).

Stdlib-only Python, no network, no API key. Runs in milliseconds on a PR diff.

## Quick start
```bash
python3 -m chainguard --base origin/main --head HEAD          # PR diff
python3 -m chainguard --diff demo/bad-pr.diff --format markdown
bash demo/run_demo.sh    # BAD agent PR -> FAIL, fixed PR -> PASS
python3 -m unittest discover -s tests -v
```

## GitHub Actions (example)
See `.github/workflows/chainguard.yml` — runs on every PR, posts the markdown
verdict to the job summary, and fails the check on findings.

## Output
`--format text|json|markdown`. Exit `1` on fail, `0` on pass, `2` on git error.

## Why
Coding agents are fast and confident; their failure mode is a green PR that
leaked a key or quietly weakened the tests that would have caught the bug.
Chainguard is the cheap, deterministic guardrail in front of `main`.

MIT licensed.
