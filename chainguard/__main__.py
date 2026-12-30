import argparse, json, subprocess, sys
from .check import run_checks

def get_diff(args):
    if args.diff:
        return open(args.diff).read() if args.diff != "-" else sys.stdin.read()
    rev = f"{args.base}...{args.head}" if args.base else "--cached"
    r = subprocess.run(["git","diff",rev], capture_output=True, text=True)
    if r.returncode: print(r.stderr, file=sys.stderr); sys.exit(2)
    return r.stdout

def main(argv=None):
    p=argparse.ArgumentParser(prog="chainguard", description="Chainguard Check: secret-leak + test-guard + danger-guard for agent PRs")
    p.add_argument("--base", default="origin/main"); p.add_argument("--head", default="HEAD")
    p.add_argument("--diff", help="diff file, or - for stdin (overrides --base/--head)")
    p.add_argument("--format", choices=["text","json","markdown"], default="text")
    p.add_argument("--strict", action="store_true", help="warnings also fail")
    a=p.parse_args(argv)
    findings=run_checks(get_diff(a))
    fails=[f for f in findings if f.severity=="fail" or (a.strict and f.severity=="warn")]
    if a.format=="json":
        print(json.dumps({"status":"fail" if fails else "pass","findings":[f.to_dict() for f in findings]},indent=2))
    elif a.format=="markdown":
        print("## ⛓️ Chainguard Check: " + ("❌ FAIL" if fails else "✅ PASS"))
        for f in findings: print(f"- **{f.severity.upper()}** `{f.check}` {f.file}:{f.line} — {f.message}")
        if not findings: print("- No findings — secret-leak, test-guard and danger-guard clean.")
    else:
        for f in findings: print(f"{f.severity.upper():4} [{f.check}] {f.file}:{f.line} {f.message}")
        print("FAIL" if fails else "PASS", f"({len(findings)} finding(s))")
    return 1 if fails else 0
if __name__=="__main__": sys.exit(main())
