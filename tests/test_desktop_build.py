"""Exercise publication and cleanup without downloading or compiling the core."""
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory
import unittest


BUILD = Path(__file__).resolve().parents[1] / "desktop-core/build.sh"


class DesktopBuild(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.output = self.root / "publish dir" / "reality-sing-box"
        self.output.parent.mkdir()
        self.scratch = self.root / "build dir"
        self.scratch.mkdir()
        tools = self.root / "tools"
        tools.mkdir()
        for tool in ["curl", "sha256sum", "tar", "patch"]:
            (tools / tool).symlink_to("/bin/true")
        go = tools / "go"
        go.write_text("""#!/bin/sh
set -eu
[ "$GOWORK" = off ]
case " $* " in *" -buildvcs=false "*) ;; *) exit 2 ;; esac
while [ "$1" != -o ]; do shift; done
printf new > "$2"
chmod +x "$2"
exit "$BUILD_STATUS"
""")
        go.chmod(0o700)
        self.env = dict(os.environ, PATH=f"{tools}:/usr/bin:/bin", TMPDIR=str(self.scratch))

    def build(self, status=0, relative=False, marker=False):
        env = dict(self.env, BUILD_STATUS=str(status))
        if relative:
            env["TMPDIR"] = self.scratch.name
        launch = [BUILD, self.output.relative_to(self.root)]
        if marker:
            # Before exec, put an unrelated directory at the old PID-based name.
            launch = ["sh", "-ec", 'mkdir "$2.tmp.$$"; echo keep >"$2.tmp.$$/marker"; exec "$@"', "wrapper", *launch]
        return subprocess.run(launch, cwd=self.root, env=env, capture_output=True, timeout=10)

    def test_failure_keeps_the_last_build_and_removes_staging_files(self):
        self.output.write_text("previous")
        self.assertNotEqual(self.build(status=1).returncode, 0)
        self.assertEqual(self.output.read_text(), "previous")
        self.assertEqual(list(self.output.parent.iterdir()), [self.output])
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_relative_temp_root_and_paths_with_spaces(self):
        result = self.build(relative=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.output.read_text(), "new")
        self.assertTrue(os.access(self.output, os.X_OK))
        self.assertEqual(list(self.scratch.iterdir()), [])

    def test_output_directory_is_not_a_file_destination(self):
        self.output.mkdir()
        self.assertNotEqual(self.build().returncode, 0)
        self.assertEqual(list(self.output.iterdir()), [])

    def test_preserves_preexisting_temporary_names(self):
        result = self.build(marker=True)
        markers = list(self.output.parent.glob("*.tmp.*/marker"))
        self.assertEqual(len(markers), 1)
        self.assertEqual(markers[0].read_text(), "keep\n")
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == "__main__":
    unittest.main()
