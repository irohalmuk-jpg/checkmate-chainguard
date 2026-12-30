"""Core checks: secret-leak + test-guard + danger-guard. Stdlib only, no network."""
from __future__ import annotations
import re
from dataclasses import dataclass, asdict

@dataclass
class Finding:
    check: str; severity: str; file: str; line: int; message: str; evidence: str = ""
    def to_dict(self): return asdict(self)

SECRET_PATTERNS = [
    ("private-key", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----")),
    ("aws-access-key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{30,}\b|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("slack-token", re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._\-]{20,}")),
    ("generic-secret", re.compile(r"(?i)\b(?:api[_-]?key|secret|password|passwd|access[_-]?token|auth[_-]?token)\b\s*[:=]\s*['\"]([^'\"]{8,})['\"]")),
]
PLACEHOLDER = re.compile(r"(?i)(example|placeholder|changeme|your[-_]|xxx+|test[-_]?key|dummy|fake|redacted|\$\{|os\.environ|getenv|<[^>]+>)")
TEST_FILE = re.compile(r"(^|/)(tests?|spec|__tests__)/|(^|/)(test_|.*_test\.|.*\.test\.|.*\.spec\.)")
PROD_EXT = re.compile(r"\.(py|js|ts|tsx|jsx|go|rs|java|rb|php|c|cpp|cs)$")
SKIP_ADDED = re.compile(r"(@pytest\.mark\.(skip|xfail)|@unittest\.skip|\bskip\s*\(|\bxit\s*\(|\bxdescribe\s*\(|t\.Skip\s*\()")
ASSERT = re.compile(r"\b(assert|expect\s*\(|assertEqual|assertTrue|require\.)")
LINT_OFF = re.compile(r"(noqa|eslint-disable|type:\s*ignore|nolint|pylint:\s*disable)")

def _redact(s: str) -> str:
    return (s[:6] + "…[redacted]") if len(s) > 6 else "[redacted]"

def check_secret_leak(added: list[tuple[str,int,str]]) -> list[Finding]:
    out=[]
    for path, lineno, text in added:
        if PLACEHOLDER.search(text):
            # still flag hard private-key headers even in examples? No: examples are docs.
            continue
        for name, pat in SECRET_PATTERNS:
            m = pat.search(text)
            if m:
                val = m.group(1) if m.groups() and m.group(1) else m.group(0)
                if PLACEHOLDER.search(val): continue
                out.append(Finding("secret-leak","fail",path,lineno,
                    f"Possible {name} added in diff — move it to a secret store / env var and rotate it if real.",
                    _redact(val)))
                break
    return out

def check_test_guard(added, removed, changed_files) -> list[Finding]:
    out=[]
    prod_changed=[f for f in changed_files if PROD_EXT.search(f) and not TEST_FILE.search(f)]
    test_changed=[f for f in changed_files if TEST_FILE.search(f)]
    # weakened tests: asserts removed, skips added
    removed_asserts=[(p,l,t) for p,l,t in removed if TEST_FILE.search(p) and ASSERT.search(t)]
    added_asserts=[(p,l,t) for p,l,t in added if TEST_FILE.search(p) and ASSERT.search(t)]
    if len(removed_asserts) > len(added_asserts):
        p,l,_=removed_asserts[0]
        out.append(Finding("test-guard","fail",p,l,
            f"Test assertions weakened: {len(removed_asserts)} removed vs {len(added_asserts)} added. "
            "A coding agent must not make CI green by deleting checks."))
    for p,l,t in added:
        if TEST_FILE.search(p) and SKIP_ADDED.search(t):
            out.append(Finding("test-guard","fail",p,l,"New skip/xfail added to a test — fix the code or justify in PR."))
        if LINT_OFF.search(t):
            out.append(Finding("test-guard","warn",p,l,"Lint/type suppression added — verify it is not hiding an agent error."))
    for f in changed_files:
        if f.startswith("DELETED:") and TEST_FILE.search(f):
            out.append(Finding("test-guard","fail",f[8:],0,"Test file deleted."))
    if prod_changed and not test_changed:
        out.append(Finding("test-guard","warn",prod_changed[0],0,
            f"Production code changed ({len(prod_changed)} file(s)) with no test change. Add/adjust a test."))
    return out


DANGER_PATTERNS = [
    ("eval-exec", re.compile(r"\b(?:eval|exec)\s*\("), "eval/exec on dynamic input is code injection waiting to happen — parse data, don't execute it."),
    ("shell-true", re.compile(r"shell\s*=\s*True|os\.system\s*\("), "Shell execution with string commands enables command injection — use argv lists without a shell."),
    ("unsafe-deserialize", re.compile(r"pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*SafeLoader)|marshal\.loads\s*\("), "Unsafe deserialization of untrusted data can execute arbitrary code — use a safe loader/format."),
    ("tls-verify-off", re.compile(r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|InsecureSkipVerify\s*:\s*true"), "TLS verification disabled — MITM can read/modify traffic. Fix the cert chain instead."),
    ("sql-format", re.compile(r"(?i)(?:execute|query)\s*\(\s*f?[\"'][^\"']*(?:SELECT|INSERT|UPDATE|DELETE)[^\"']*(?:%s|\{|\+\s*\w)"), "SQL built by string formatting — use parameterized queries."),
    ("curl-pipe-shell", re.compile(r"curl[^|\n]*\|\s*(?:sudo\s+)?(?:ba)?sh\b|wget[^|\n]*\|\s*(?:ba)?sh\b"), "curl | sh executes unreviewed remote code in CI — pin and verify the artifact."),
    ("ci-write-all", re.compile(r"permissions\s*:\s*write-all|pull_request_target\s*:"), "Over-privileged CI trigger/permissions — scope tokens to least privilege."),
    ("chmod-777", re.compile(r"chmod\s+(?:-R\s+)?0?777\b"), "World-writable permissions — grant the minimum needed."),
]
ENV_FILE = re.compile(r"(^|/)\.env(\.|$)|(^|/)(id_rsa|.*\.pem|.*\.key|credentials\.json)$")

def check_danger_guard(added, changed_files) -> list[Finding]:
    out=[]
    for f in changed_files:
        base=f[8:] if f.startswith("DELETED:") else f
        if not f.startswith("DELETED:") and ENV_FILE.search(base) and not base.endswith((".example",".sample",".template")):
            out.append(Finding("danger-guard","fail",base,0,"Credential/env file added to the repo — keep secrets out of git, commit a .env.example instead."))
    for path, lineno, text in added:
        if TEST_FILE.search(path):
            continue
        for name, pat, msg in DANGER_PATTERNS:
            if pat.search(text):
                sev = "warn" if name in ("ci-write-all",) else "fail"
                out.append(Finding("danger-guard",sev,path,lineno,f"{name}: {msg}"))
                break
    return out

def parse_diff(diff: str):
    added=[]; removed=[]; files=[]; cur=""; new_line=0; old_line=0
    for raw in diff.splitlines():
        if raw.startswith("+++ b/"):
            cur=raw[6:].strip()
            if cur not in files: files.append(cur)
        elif raw.startswith("--- a/"):
            old=raw[6:].strip()
            # deletion marker handled via +++ /dev/null below
            cur_old=old
        elif raw.startswith("+++ /dev/null"):
            files.append("DELETED:"+cur_old)
        elif raw.startswith("@@"):
            m=re.search(r"-(\d+)(?:,\d+)? \+(\d+)", raw)
            if m: old_line=int(m.group(1)); new_line=int(m.group(2))
        elif raw.startswith("+") and not raw.startswith("+++"):
            added.append((cur,new_line,raw[1:])); new_line+=1
        elif raw.startswith("-") and not raw.startswith("---"):
            removed.append((cur,old_line,raw[1:])); old_line+=1
        elif not raw.startswith("\\"):
            new_line+=1; old_line+=1
    return added, removed, files

def run_checks(diff: str) -> list[Finding]:
    added, removed, files = parse_diff(diff)
    return check_secret_leak(added) + check_test_guard(added, removed, files) + check_danger_guard(added, files)
