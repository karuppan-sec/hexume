"""VM launcher helpers and mount refusals (no admin rights, AIM or WinFsp needed)."""

import errno
import tempfile
import unittest
from pathlib import Path

from dfir_processor.core.evidence import DirectorySource
from dfir_processor.core.mount import FSP_FUSE_DELETE_OK, EvidenceFS
from dfir_processor.core.vm import AimSetup, VmLauncher, provider_for, vm_name_for


class VmHelpers(unittest.TestCase):
    def test_provider_by_extension(self):
        self.assertEqual(provider_for(Path("x/disk.E01")), "LibEwf")
        self.assertEqual(provider_for(Path("disk.vhdx")), "DiscUtils")
        self.assertEqual(provider_for(Path("disk.dd")), "None")
        self.assertEqual(provider_for(Path("disk.001")), "MultiPartRaw")
        self.assertIsNone(provider_for(Path("triage.zip")))          # collections cannot boot

    def test_vm_name_is_safe(self):
        self.assertEqual(vm_name_for("2026/014", "EV:01"), "DFIR 2026_014 EV_01")
        self.assertEqual(vm_name_for("", ""), "DFIR")
        self.assertLessEqual(len(vm_name_for("x" * 100, "y")), 60)

    def test_ps_args_skip_empty_and_keep_spaces(self):
        args = VmLauncher._ps_args(Path("C:/a b/launch.ps1"), [("-Image", Path("C:/ev dir/a.E01")), ("-AimLl", ""),
                                                               ("-Cpus", 2)])
        self.assertEqual(args[:5], ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", str(Path("C:/a b/launch.ps1"))])
        self.assertIn(str(Path("C:/ev dir/a.E01")), args)
        self.assertNotIn("-AimLl", args)
        self.assertEqual(args[-2:], ["-Cpus", "2"])

    def test_discover_layout(self):
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            (root / "cli" / "x64").mkdir(parents=True)
            (root / "driver" / "Win10").mkdir(parents=True)
            for f in ("cli/aim_cli.exe", "cli/x64/aim_ll.exe", "driver/Win10/phdskmnt.inf"):
                (root / f).write_bytes(b"")
            s = AimSetup.discover(root)
            self.assertEqual(s.cli, root / "cli" / "aim_cli.exe")
            self.assertEqual(s.ll, root / "cli" / "x64" / "aim_ll.exe")
            self.assertEqual(s.driver_dir, root / "driver")
            self.assertFalse(s.ewf)                                   # libewf.dll must sit next to aim_cli
            (root / "cli" / "libewf.dll").write_bytes(b"")
            self.assertTrue(AimSetup.discover(root).ewf)

    def test_launch_refuses_non_disk_evidence(self):
        with tempfile.TemporaryDirectory() as d:
            ok, msg = VmLauncher(Path(d), AimSetup()).launch(Path(d) / "c.zip", "x")
            self.assertFalse(ok)
            self.assertIn("not a bootable disk image", msg)


class MountRefusals(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name)
        (root / "C" / "Users" / "alice").mkdir(parents=True)
        (root / "C" / "Users" / "alice" / "a.txt").write_bytes(b"evidence")
        self.fs = EvidenceFS(DirectorySource(root))

    def tearDown(self):
        self.tmp.cleanup()

    def errno_of(self, fn, *args):
        try:
            fn(*args)
        except OSError as e:          # fusepy's FuseOSError is an OSError
            return e.errno
        return 0

    def test_delete_access_denied(self):
        self.assertEqual(self.errno_of(self.fs.access, "/C/Users/alice/a.txt", FSP_FUSE_DELETE_OK), errno.EACCES)
        self.assertEqual(self.errno_of(self.fs.access, "/C/Users/alice", FSP_FUSE_DELETE_OK), errno.EACCES)

    def test_read_access_allowed(self):
        self.assertEqual(self.errno_of(self.fs.access, "/C/Users/alice/a.txt", 4), 0)

    def test_modifications_refused(self):
        for op, args in (("unlink", ("/C/Users/alice/a.txt",)), ("rename", ("/C/Users/alice/a.txt", "/b.txt")),
                         ("mkdir", ("/C/new", 0o755)), ("write", ("/C/Users/alice/a.txt", b"x", 0, 0))):
            self.assertEqual(self.errno_of(getattr(self.fs, op), *args), errno.EROFS, op)


if __name__ == "__main__":
    unittest.main()
