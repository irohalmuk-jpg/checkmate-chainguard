import unittest
from chainguard.check import run_checks

def diff(path, added, removed=()):
    lines=[f"--- a/{path}",f"+++ b/{path}","@@ -1,3 +1,3 @@"]
    lines+=["-"+r for r in removed]+["+"+a for a in added]
    return "\n".join(lines)+"\n"

class TestChainguard(unittest.TestCase):
    def test_secret_leak_fails_and_redacts(self):
        fake="ghp_"+"A"*36
        f=run_checks(diff("app.py",[f'TOKEN = "{fake}"']))
        self.assertTrue(any(x.check=="secret-leak" and x.severity=="fail" for x in f))
        self.assertNotIn(fake, str([x.to_dict() for x in f]))
    def test_placeholder_passes(self):
        f=run_checks(diff("app.py",['API_KEY = "your-api-key-here"']))
        self.assertFalse([x for x in f if x.check=="secret-leak"])
    def test_env_var_passes(self):
        f=run_checks(diff("app.py",['key = os.environ["API_KEY"]']))
        self.assertFalse([x for x in f if x.check=="secret-leak"])
    def test_deleted_assert_fails(self):
        f=run_checks(diff("tests/test_app.py",["pass"],removed=["assert total() == 42"]))
        self.assertTrue(any(x.check=="test-guard" and x.severity=="fail" for x in f))
    def test_skip_added_fails(self):
        f=run_checks(diff("tests/test_app.py",["@pytest.mark.skip(reason='later')"]))
        self.assertTrue(any(x.severity=="fail" for x in f))
    def test_prod_without_test_warns(self):
        f=run_checks(diff("app.py",["x = 1"]))
        self.assertTrue(any(x.severity=="warn" for x in f))
    def test_clean_pr_passes(self):
        d=diff("app.py",["def add(a,b): return a+b"])+diff("tests/test_app.py",["assert add(1,2)==3"])
        self.assertFalse([x for x in run_checks(d) if x.severity=="fail"])
if __name__=="__main__": unittest.main()

class TestDangerGuard(unittest.TestCase):
    def test_eval_fails(self):
        f=run_checks(diff("app.py",["result = eval(user_input)"])+diff("tests/test_app.py",["assert True"]))
        self.assertTrue(any(x.check=="danger-guard" and x.severity=="fail" for x in f))
    def test_tls_off_fails(self):
        f=run_checks(diff("app.py",["requests.get(url, verify=False)"])+diff("tests/test_app.py",["assert True"]))
        self.assertTrue(any(x.check=="danger-guard" for x in f))
    def test_env_file_fails(self):
        f=run_checks(diff(".env",["FOO=bar"]))
        self.assertTrue(any(x.check=="danger-guard" and x.severity=="fail" for x in f))
    def test_env_example_passes(self):
        f=run_checks(diff(".env.example",["FOO=your-value"]))
        self.assertFalse([x for x in f if x.check=="danger-guard"])
    def test_safe_code_passes(self):
        f=run_checks(diff("app.py",["data = json.loads(payload)"])+diff("tests/test_app.py",["assert data"]))
        self.assertFalse([x for x in f if x.check=="danger-guard"])
