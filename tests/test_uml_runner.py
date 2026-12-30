"""Exercise the UML runner's error paths without a kernel, network or privileges."""
import fcntl
import hashlib
import os
from pathlib import Path
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import unittest


RUNNER = Path(__file__).resolve().parent / "uml/run.sh"


class UmlRunner(unittest.TestCase):
    def setUp(self):
        work = TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.directory = Path(work.name)
        self.kernel = self.directory / "linux-6.18.71/linux"
        self.kernel.parent.mkdir(mode=0o700)
        self.kernel.write_text("""#!/bin/sh
for arg do
    case "$arg" in RK_LOG=*) log=${arg#RK_LOG=} ;; esac
done
if [ -n "$OUTPUT" ]; then printf '%s\\n' "$OUTPUT" > "$log"; fi
exit "$STATUS"
""")
        self.kernel.chmod(0o700)

    def boot(self, output="PASS fixture\nRESULT: 0 failure(s)\nEXIT=0", status=0, **options):
        env = dict(os.environ, UML_DIR=str(self.directory), KVER="6.18.71",
                   NATIVE_ONLY="1", KERNEL="1", OUTPUT=output, STATUS=str(status))
        env.update(options)
        return subprocess.run([RUNNER], env=env, timeout=10, capture_output=True, text=True)

    def build(self, version="6.13.0", checksum="0" * 64):
        tools = self.directory / "tools"
        tools.mkdir(exist_ok=True)
        for command in ("bison", "flex", "make", "curl"):
            script = tools / command
            body = "exit 0"
            if command == "curl":
                body = """while [ "$1" != -o ]; do shift; done
cp "$ARCHIVE" "$2" """
            script.write_text("#!/bin/sh\nset -eu\n" + body + "\n")
            script.chmod(0o700)
        env = dict(os.environ, PATH=f"{tools}:/usr/bin:/bin", UML_DIR=str(self.directory), KVER=version,
                   ARCHIVE=str(self.directory / "archive"), KERNEL_SHA256=checksum)
        return subprocess.run([RUNNER.with_name("build.sh")], env=env, timeout=10, capture_output=True, text=True)

    def test_build_excludes_runners_and_other_builds(self):
        lock = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            fcntl.flock(lock, fcntl.LOCK_SH)
            self.assertEqual(self.boot().returncode, 0)
            self.assertIn("in use", self.build().stderr)
            fcntl.flock(lock, fcntl.LOCK_EX)
            self.assertIn("in use", self.boot().stderr)
            self.assertIn("in use", self.build().stderr)
        finally:
            os.close(lock)
        self.assertEqual(self.boot().returncode, 0)

    def test_download_and_checksum_failure_preserve_previous_cache_entries(self):
        original = self.directory / "unrelated"
        original.write_text("keep")
        (self.directory / "linux.tar.xz").symlink_to(original)
        (self.directory / "archive").write_bytes(b"invalid archive")
        failed = self.build()
        self.assertNotEqual(failed.returncode, 0)
        self.assertIn("FAILED", failed.stdout)
        self.assertEqual(original.read_text(), "keep")
        self.assertFalse((self.directory / "linux-6.13.0").exists())
        self.assertFalse(list(self.directory.glob(".linux-*")))

    def test_checked_source_is_installed_once_and_reusable_offline(self):
        source = self.directory / "source"
        source.mkdir()
        (source / "scripts").mkdir()
        config = source / "scripts/config"
        config.write_text("#!/bin/sh\nexit 0\n")
        config.chmod(0o700)
        archive = self.directory / "archive"
        with tarfile.open(archive, "w:xz") as tar:
            tar.add(source, arcname="linux-6.13.0")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        first = self.build(checksum=digest)
        self.assertEqual(first.returncode, 0, first.stderr)
        self.assertTrue((self.directory / "linux-6.13.0/scripts/config").is_file())
        self.assertFalse((self.directory / "linux.tar.xz").exists())
        self.assertFalse(list(self.directory.glob(".linux-*")))
        archive.unlink()
        self.assertEqual(self.build(checksum=digest).returncode, 0)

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

    def test_paths_round_trip_without_splitting_kernel_arguments(self):
        cache = self.directory / 'kernel "cache"'
        cache.mkdir(mode=0o700)
        self.kernel.parent.rename(cache / self.kernel.parent.name)
        kernel = cache / self.kernel.parent.name / self.kernel.name
        code = kernel.read_text().replace('for arg do', r"""for arg do
    # UML joins argv with spaces before Linux parses the command line.
    case "$arg" in
        *' '*|*'"'*) exit 42 ;;
        RK_BIN=*) test "${arg#RK_BIN=}" -ef "$BIN" || exit 43 ;;
        RK_CLIENT_BIN=*) test "${arg#RK_CLIENT_BIN=}" -ef "$CLIENT_BIN" || exit 44 ;;
        RK_XRAY=*) test "${arg#RK_XRAY=}" -ef "$XRAY" || exit 45 ;;
    esac""")
        kernel.write_text(code)
        binaries = {name: str(cache / f"{name} with spaces") for name in ["BIN", "CLIENT_BIN", "XRAY"]}
        for binary in binaries.values():
            Path(binary).touch(mode=0o700)
        result = self.boot(UML_DIR=str(cache), **binaries)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue((cache / "guest.log").is_file())
        self.assertFalse(list(cache.glob(".guest-*")))

    def test_bad_fixture_size_never_reaches_the_kernel(self):
        for size in ("0", "-1", "hello world", "1+1", "08", "1" * 100):
            result = self.boot(BIG_MB=size)
            self.assertEqual(result.returncode, 2)
            self.assertIn("BIG_MB", result.stderr)
        self.assertFalse((self.directory / "guest.log").exists())

    def test_a_late_kernel_failure_cannot_be_a_pass(self):
        self.assertNotEqual(self.boot(status=17).returncode, 0)

    def test_guest_reports_one_consistent_result_before_exit(self):
        result = "RESULT: 0 failure(s)"
        success = f"PASS fixture\n{result}\nEXIT=0"
        self.assertEqual(self.boot(success + "\nPowering off.").returncode, 0)
        for output in [
            f"PASS one\nFAIL two\n{result}\nEXIT=0",
            f"PASS one\nRESULT: 1 failure(s)\n{result}\nEXIT=0",
            f"PASS one\nEXIT=0\n{result}",
            success + "\nEXIT=2",
            success + "\nPASS another test",
        ]:
            with self.subTest(output=output):
                self.assertNotEqual(self.boot(output).returncode, 0)

    def test_invalid_modes_cannot_silently_skip_kernel_checks(self):
        for name in ("KERNEL", "NATIVE_ONLY"):
            result = self.boot(**{name: "typo"})
            self.assertEqual(result.returncode, 2)
            self.assertIn(name, result.stderr)
        self.assertFalse((self.directory / "guest.log").exists())
        self.assertEqual(self.boot(KERNEL="0").returncode, 0)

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
