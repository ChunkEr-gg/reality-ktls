"""Exercise the UML runner's error paths without a kernel, network or privileges."""
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest


RUNNER = Path(__file__).resolve().parent / "uml/run.sh"


class UmlRunner(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)
        self.kernel = self.directory / "linux-6.8.12/linux"
        self.kernel.parent.mkdir(mode=0o700)
        self.kernel.write_text("""#!/bin/sh
for arg do
    case "$arg" in RK_LOG=*) log=${arg#RK_LOG=} ;; esac
done
if [ -n "$OUTPUT" ]; then printf '%s\\n' "$OUTPUT" > "$log"; fi
exit "$STATUS"
""")
        self.kernel.chmod(0o700)

    def boot(self, output="PASS fixture\nRESULT: 0 failure(s)\nEXIT=0", status=0):
        env = dict(os.environ, UML_DIR=str(self.directory), KVER="6.8.12",
                   NATIVE_ONLY="1", OUTPUT=output, STATUS=str(status))
        return subprocess.run([RUNNER], env=env, timeout=10, capture_output=True, text=True)

    def test_only_current_successful_run_counts(self):
        completed = self.boot()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        self.assertIn("passes: 1", completed.stdout)
        self.assertNotEqual(self.boot("").returncode, 0)
        self.assertNotEqual(self.boot("PASS interrupted").returncode, 0)
        self.assertNotEqual(self.boot("FAIL fixture\nEXIT=1").returncode, 0)
        self.assertNotEqual(self.boot("EXIT=0").returncode, 0)
        self.assertNotEqual(self.boot("PASS one\nRESULT: 1 failure(s)\nEXIT=0").returncode, 0)
        self.assertFalse(list(self.directory.glob(".guest-*")))

    def test_a_late_kernel_failure_cannot_be_a_pass(self):
        self.assertNotEqual(self.boot(status=17).returncode, 0)

    def test_runs_leave_existing_directories_and_files_alone(self):
        for name in ["work", "home"]:
            dest = self.directory / name
            dest.mkdir()
            (dest / "existing").write_text("keep")
        target = self.directory / "unrelated"
        target.write_text("keep")
        (self.directory / "console.log").symlink_to(target)
        result = self.boot()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_text(), "keep")
        for name in ["work", "home"]:
            self.assertEqual((self.directory / name / "existing").read_text(), "keep")

    def test_a_shared_kernel_directory_is_refused(self):
        self.kernel.parent.chmod(0o770)
        self.assertNotEqual(self.boot().returncode, 0)
        self.assertFalse((self.directory / "guest.log").exists())

    def test_a_writable_kernel_inside_a_private_directory_is_refused(self):
        self.kernel.chmod(0o770)
        self.assertNotEqual(self.boot().returncode, 0)
        self.assertFalse((self.directory / "guest.log").exists())


if __name__ == "__main__":
    unittest.main()
