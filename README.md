# ⛓️ Chainguard Check

**Coding agents ship fast — and their worst PRs look green.** Chainguard is a
deterministic **Check** for the Checkmate AI-security hackathon that catches
the three classic agent mistakes *before they reach `main`*:

| Check | Catches | Severity |
|---|---|---|
| **secret-leak** | Hardcoded API keys / tokens / private keys / JWTs added in a diff (evidence redacted; placeholders & `os.environ[...]` pass) | FAIL |
| **test-guard** | CI made green by deleting assertions, adding `skip`/`xfail`, deleting test files; prod change with no test change | FAIL / WARN |
| **danger-guard** | `eval`/`exec`, `shell=True`, unsafe pickle/YAML, TLS `verify=False`, SQL string-formatting, `curl \| sh`, `chmod 777`, committed `.env`/key files, over-privileged CI | FAIL / WARN |

Stdlib-only Python. No network, no API key, no model call — milliseconds on a
PR diff, zero false-positive surface from an LLM judge.

## Quick start
```bash
python3 -m chainguard --base origin/main --head HEAD           # PR diff
python3 -m chainguard --diff demo/bad-pr.diff --format markdown
bash demo/run_demo.sh    # BAD agent PR -> FAIL (5 findings), fixed PR -> PASS
python3 -m unittest discover -s tests -v                       # 12 tests
```

## Demo (fail → pass)
`demo/bad-pr.diff` is a realistic agent PR: hardcoded key, deleted assert,
added skip, `eval()` on request input, TLS verification off → **FAIL, exit 1**
with a fix hint per finding. `demo/good-pr.diff` is the same change done
right: env var, asserts kept and extended, `json.loads`, verified TLS →
**PASS, exit 0**.

## GitHub Actions
`.github/workflows/chainguard.yml` runs on every PR, writes the markdown
verdict to the job summary, and fails the check on findings — so the agent
(or human) gets a red check with exact file:line reasons, not a vibe.

## Output
`--format text|json|markdown`, `--strict` makes warnings fail.
Exit `1` on fail, `0` on pass, `2` on git error.

## Why deterministic?
An LLM reviewer can be talked out of a finding by the same agent that wrote
the code. A diff-level rule cannot. Chainguard is the cheap, ungameable
guardrail in front of `main`; deep semantic review layers on top.

MIT licensed.
