"""Process page: one short, coloured status per module, from the last run's job record."""

import unittest

try:
    from dfir_processor.core.eztools import MODULES_BY_KEY
    from dfir_processor.gui.page_process import NO_INPUT, looked_for, module_status
except ImportError:                       # PySide6 not installed
    module_status = None


@unittest.skipIf(module_status is None, "PySide6 not installed")
class ModuleStatus(unittest.TestCase):
    def kind(self, key, status, message="", rows=0, tool_ok=True):
        return module_status(MODULES_BY_KEY[key], status, message, rows, tool_ok)

    def test_kinds(self):
        self.assertEqual(self.kind("prefetch", "done", rows=1234)[:2], ("records", "<b>1,234</b> records"))
        self.assertEqual(self.kind("shellbags", "done", "No records")[0], "empty")
        k, text, tip = self.kind("prefetch", "skipped", NO_INPUT)
        self.assertEqual((k, text), ("absent", "Not in this evidence"))
        self.assertIn("C:\\Windows\\Prefetch\\*.pf", tip)
        self.assertEqual(self.kind("amcache", "", tool_ok=False)[0], "tool")
        self.assertEqual(self.kind("recyclebin", "skipped", "Cancelled")[0], "stopped")
        self.assertEqual(self.kind("lnk", "failed", "Cancelled")[0], "stopped")
        self.assertEqual(self.kind("prefetch", "", "")[0], "")                   # never run: nothing shown
        self.assertEqual(self.kind("prefetch", "unfinished")[0], "unfinished")

    def test_failure_is_short_and_links_its_log(self):
        k, text, tip = self.kind("registry", "failed", "RECmd exited with code 1 (see logs/registry_0.log)", rows=4)
        self.assertEqual(k, "failed")                                            # a failed re-run is not hidden
        self.assertIn("Failed: exit code 1", text)
        self.assertIn("log:registry_0.log", text)
        self.assertIn("earlier run", tip)

    def test_looked_for_user_paths(self):
        tip = looked_for(MODULES_BY_KEY["shellbags"])
        self.assertIn("<each user profile>\\NTUSER.DAT", tip)


if __name__ == "__main__":
    unittest.main()
