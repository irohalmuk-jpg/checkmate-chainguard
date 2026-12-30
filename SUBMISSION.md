# Checkmate submission packet (LOCAL ONLY — not registered/published)

- Hackathon: Checkmate (WeMakeDevs), online 28–31 Jan 2027, submit by
  1 Feb 2027 01:30 WIB. Prize pool $10,000 (1st $5,000/trip, 2nd $3,000, 3rd $2,000).
- Project: **Chainguard Check** — deterministic PR guardrail for coding agents:
  secret-leak + test-guard + danger-guard. Stdlib Python, no network/API key.
- Demo (fail→pass): `bash demo/run_demo.sh`
  - Bad PR: hardcoded key + deleted assert + skip + eval + TLS-off → FAIL (5 findings, exit 1)
  - Fixed PR: env var + asserts extended + json.loads + verified TLS → PASS (exit 0)
- Tests: 12/12 passing (`python3 -m unittest discover -s tests -v`)

## Copy-ready submission fields
- Title: Chainguard Check — stop coding-agent mistakes before main
- Tagline: A deterministic Check that fails PRs which leak secrets, weaken
  tests, or add dangerous patterns — no LLM judge to talk out of it.
- Track: AI agent / security Check
- Repo: (fill after publish) · License: MIT · Demo video: (fill after record)

## Publish steps (need Almuk approval — do NOT publish yet)
1. Almuk: register WeMakeDevs Checkmate + get Chainguard org ID.
2. Almuk approves public GitHub repo (open-source license required) → push,
   enable Actions, open demo PR red→green, screenshot both states.
3. Record 60–90s demo video: run_demo.sh FAIL → explain findings → PASS.
4. Submit form with fields above before 1 Feb 2027 01:30 WIB.
