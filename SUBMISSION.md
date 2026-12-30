# Checkmate submission packet (LOCAL ONLY — not registered/published)

- Hackathon: Checkmate (WeMakeDevs), online 28–31 Jan 2027, submit by
  1 Feb 2027 01:30 WIB. Prize pool $10,000 (1st $5,000/trip, 2nd $3,000, 3rd $2,000).
- Project: Chainguard Check — secret-leak + test-guard for coding-agent PRs.
- Demo (fail→pass): `bash demo/run_demo.sh`
  - Bad PR: hardcoded key + deleted assert + added skip → FAIL (exit 1)
  - Fixed PR: env var + kept/added asserts → PASS (exit 0)
- Tests: 7/7 passing (`python3 -m unittest discover -s tests -v`)

## Almuk steps before submit (need his approval)
1. Register WeMakeDevs Checkmate + get Chainguard org ID.
2. Approve publishing this repo to public GitHub (open-source license required).
3. Record demo video (run_demo.sh fail→pass) + open demo PR showing check red→green.
