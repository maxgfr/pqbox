import importlib.util
import json
from pathlib import Path
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("integration", Path(__file__).with_name("check-integration.py"))
assert spec and spec.loader
integration = importlib.util.module_from_spec(spec)
spec.loader.exec_module(integration)


class LockFileTests(unittest.TestCase):
    def test_ecosystems(self):
        cases = {
            "package-lock.json": json.dumps({"packages": {"node_modules/pqbox": {"version": "1.2.1"}}}),
            "pnpm-lock.yaml": "packages:\n  pqbox@1.2.1:\n",
            "bun.lock": '"pqbox": ["pqbox@1.2.1", "", {}]',
            "Cargo.lock": '[[package]]\nname = "pqbox"\nversion = "1.2.1"\n',
        }
        with tempfile.TemporaryDirectory() as tmp:
            for filename, data in cases.items():
                p = Path(tmp) / filename
                p.write_text(data)
                self.assertEqual(integration.lock_versions(p)["pqbox"], {(1, 2, 1)})

    def test_legacy_llm_detected(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "bun.lock"
            p.write_text('"llm-connect": ["llm-connect@2.11.1", "", {}]')
            self.assertEqual(integration.lock_versions(p)["llm-connect"], {(2, 11, 1)})


if __name__ == "__main__":
    unittest.main()
