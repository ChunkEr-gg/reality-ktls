"""Tests for scripts/install.sh (both zero-dependency curl mode and gh provenance mode)."""
import hashlib
import http.server
import io
import json
from pathlib import Path
import stat
import subprocess
import tarfile
import tempfile
import threading
import unittest

ROOT = Path(__file__).resolve().parent.parent
SCRIPT = ROOT / "scripts" / "install.sh"
COMMIT = "a" * 40
FAKE_BIN = b"#!/bin/sh\nif [ \"${1:-}\" = \"version\" ]; then echo 'reality-ktls 2.0.0-alpha.6'; fi\n"


def make_archive(members: dict[str, bytes]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as bundle:
        for name, content in members.items():
            info = tarfile.TarInfo(name=name)
            info.size = len(content)
            info.mode = 0o755
            bundle.addfile(info, fileobj=io.BytesIO(content))
    return buf.getvalue()


class MockGitHub:
    def __init__(self, archive_name: str, archive_bytes: bytes, *,
                 tag: str = "v2.0.0-alpha.6", others: tuple[str, ...] = (),
                 tamper_sha: bool = False, reorder_asset_keys: bool = False,
                 missing_archive: bool = False):
        digest = hashlib.sha256(archive_bytes).hexdigest()
        if tamper_sha:
            digest = "0" * 64
        if reorder_asset_keys:
            asset_obj = {
                "browser_download_url": f"http://example/releases/download/{tag}/{archive_name}",
                "uploader": {"name": "other", "digest": "sha256:" + "f" * 64},
                "digest": f"sha256:{digest}",
                "name": archive_name,
            }
        else:
            asset_obj = {
                "name": archive_name,
                "digest": f"sha256:{digest}",
                "browser_download_url": f"http://example/releases/download/{tag}/{archive_name}",
            }
        release_obj = {
            "tag_name": tag,
            "draft": False,
            "prerelease": True,
            "assets": [
                asset_obj,
                {
                    "name": "provenance.sigstore.json",
                    "digest": "sha256:" + "b" * 64,
                    "browser_download_url": f"http://example/releases/download/{tag}/provenance.sigstore.json",
                },
            ],
        }
        releases_list = [
            {"tag_name": "v9.9.9-draft", "draft": True, "assets": []},
            *({"tag_name": other, "draft": False, "assets": []} for other in others[:-1]),
            release_obj,
            *({"tag_name": other, "draft": False, "assets": []} for other in others[-1:]),
        ]
        routes = {
            "/repos/ChunkEr-gg/reality-ktls/releases?per_page=30": json.dumps(releases_list).encode(),
            f"/repos/ChunkEr-gg/reality-ktls/releases/tags/{tag}": json.dumps(release_obj).encode(),
            f"/repos/ChunkEr-gg/reality-ktls/commits/{tag}": json.dumps({"sha": COMMIT}).encode(),
            f"/ChunkEr-gg/reality-ktls/releases/download/{tag}/provenance.sigstore.json": b'{"stub":true}\n',
        }
        if not missing_archive:
            routes[f"/ChunkEr-gg/reality-ktls/releases/download/{tag}/{archive_name}"] = archive_bytes

        self.tokens = tokens = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                tokens.append(self.headers["Authorization"])
                body = routes.get(self.path)
                if body is None:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *_args):
                pass

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.server.shutdown()
        self.server.server_close()


def build_env(work: Path, base_url: str, *, fake_os: str, fake_arch: str,
              with_gh: bool = False, gh_verify_ok: bool = True):
    bin_dir = work / "stub-bin"
    bin_dir.mkdir(parents=True, exist_ok=True)
    real_uname = subprocess.check_output(["which", "uname"], text=True).strip()
    uname = bin_dir / "uname"
    uname.write_text(f"""#!/bin/sh
case "${{1:-}}" in
  -s) printf '%s\\n' "{fake_os}" ;;
  -m) printf '%s\\n' "{fake_arch}" ;;
  *) exec "{real_uname}" "$@" ;;
esac
""")
    uname.chmod(0o755)

    # Link only standard tools needed for curl-only mode (hide system gh unless with_gh=True).
    for tool in ("curl", "tar", "gzip", "awk", "sed", "tr", "cat", "mktemp", "cp", "mv", "chmod", "mkdir", "rm", "dirname", "sha256sum", "sh"):
        found = subprocess.run(["which", tool], capture_output=True, text=True)
        if found.returncode == 0:
            link = bin_dir / tool
            if not link.exists():
                link.symlink_to(found.stdout.strip())

    if with_gh:
        gh = bin_dir / "gh"
        gh.write_text(f"""#!/bin/sh
set -eu
case "$1" in
  auth) exit 0 ;;
  attestation) exit {0 if gh_verify_ok else 1} ;;
  *) exit 1 ;;
esac
""")
        gh.chmod(0o755)

    home = work / "home"
    home.mkdir(exist_ok=True)
    return {
        "PATH": str(bin_dir),
        "HOME": str(home),
        "TMPDIR": str(work),
        "REALITY_KTLS_API_BASE": base_url,
        "REALITY_KTLS_DL_BASE": base_url,
    }


class InstallScriptTests(unittest.TestCase):
    def test_posix_syntax(self):
        subprocess.run(["sh", "-n", str(SCRIPT)], check=True)

    def test_curl_only_install_and_upgrade_linux(self):
        archive = make_archive({"reality-ktls": FAKE_BIN})
        with tempfile.TemporaryDirectory() as tmp, MockGitHub("reality-ktls-client-linux-x86_64.tar.gz", archive) as gh_api:
            work = Path(tmp)
            env = build_env(work, gh_api.base, fake_os="Linux", fake_arch="x86_64", with_gh=False)
            dest = work / "bin"
            env["PATH"] = f"{dest}:{env['PATH']}"
            res = subprocess.run(["sh", str(SCRIPT), "--dir", str(dest)],
                                 env=env, capture_output=True, text=True, check=True)
            installed = dest / "northstar-client"
            self.assertTrue(installed.is_file())
            self.assertEqual(stat.S_IMODE(installed.stat().st_mode), 0o755)
            self.assertIn("Verified SHA-256 checksum.", res.stdout)
            self.assertIn("Installed reality-ktls 2.0.0-alpha.6", res.stdout)
            self.assertIn("Run: northstar-client", res.stdout)
            # Idempotent upgrade in place.
            subprocess.run(["sh", str(SCRIPT), "--dir", str(dest)],
                           env=env, capture_output=True, text=True, check=True)

    def test_takes_the_newest_version_wherever_github_lists_it(self):
        # GitHub sorts the releases of one day by name: the first case is what it answered.
        archive = make_archive({"reality-ktls": FAKE_BIN})
        for tag, others in [
            ("v2.0.0-alpha.10", ("v2.0.0-alpha.9", "v2.0.0-alpha.8", "v2.0.0-alpha.7")),
            ("v2.0.0-beta.1", ("v2.0.0-alpha.11", "v2.0.0-alpha.2")),
            ("v2.0.0", ("v2.0.0-rc.1", "v1.9.9", "nightly", "v2.0.0-alpha.10")),
            ("v2.10.0", ("v2.9.1", "v2.10.0-rc.1", "v2.2.0")),
        ]:
            with (self.subTest(tag=tag), tempfile.TemporaryDirectory() as tmp,
                  MockGitHub("reality-ktls-client-linux-x86_64.tar.gz", archive, tag=tag, others=others) as gh_api):
                work = Path(tmp)
                env = build_env(work, gh_api.base, fake_os="Linux", fake_arch="x86_64")
                res = subprocess.run(["sh", str(SCRIPT), "--dir", str(work / "bin")],
                                     env=env, capture_output=True, text=True)
                self.assertEqual(res.returncode, 0, res.stderr)
                self.assertIn(f"({tag})", res.stdout)

    def test_the_token_is_for_github_only_and_not_for_other_users_of_the_machine(self):
        archive = make_archive({"reality-ktls": FAKE_BIN})
        with tempfile.TemporaryDirectory() as tmp, MockGitHub("reality-ktls-client-linux-x86_64.tar.gz", archive) as gh_api:
            work = Path(tmp)
            env = build_env(work, gh_api.base, fake_os="Linux", fake_arch="x86_64") | {"GITHUB_TOKEN": "s3cret"}
            curl = work / "stub-bin" / "curl"
            real, seen = curl.resolve(), work / "seen"
            curl.unlink()
            # What everybody can see of a program that runs.
            curl.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{seen}"\nexec "{real}" "$@"\n')
            curl.chmod(0o755)
            subprocess.run(["sh", str(SCRIPT), "--dir", str(work / "bin")],
                           env=env, capture_output=True, text=True, check=True)
            self.assertEqual(set(gh_api.tokens), {"Bearer s3cret"})
            self.assertIn("releases/download", seen.read_text())
            self.assertNotIn("s3cret", seen.read_text())

    def test_macos_arm64_and_intel_rejection(self):
        archive = make_archive({"reality-ktls": FAKE_BIN})
        with tempfile.TemporaryDirectory() as tmp, MockGitHub("reality-ktls-client-macos-arm64.tar.gz", archive) as gh_api:
            work = Path(tmp)
            env = build_env(work / "arm", gh_api.base, fake_os="Darwin", fake_arch="arm64", with_gh=True)
            dest = work / "mac-bin"
            res = subprocess.run(["sh", str(SCRIPT), "--dir", str(dest)],
                                 env=env, capture_output=True, text=True, check=True)
            self.assertTrue((dest / "northstar-client").is_file())
            self.assertIn("Verified Sigstore provenance.", res.stdout)
            self.assertIn("~/.zshrc", res.stdout)
            self.assertIn("northstar-client", res.stdout)

            intel_env = build_env(work / "x64", gh_api.base, fake_os="Darwin", fake_arch="x86_64")
            bad = subprocess.run(["sh", str(SCRIPT)], env=intel_env, capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("Apple silicon", bad.stderr)

    def test_server_flag_and_macos_refusal(self):
        archive = make_archive({"reality-ktls": FAKE_BIN})
        with tempfile.TemporaryDirectory() as tmp, MockGitHub("reality-ktls-linux-x86_64.tar.gz", archive) as gh_api:
            work = Path(tmp)
            env = build_env(work / "lin", gh_api.base, fake_os="Linux", fake_arch="x86_64")
            dest = work / "srv"
            subprocess.run(["sh", str(SCRIPT), "--server", "--dir", str(dest)],
                           env=env, capture_output=True, text=True, check=True)
            self.assertTrue((dest / "reality-ktls").is_file())

            mac_env = build_env(work / "mac", gh_api.base, fake_os="Darwin", fake_arch="arm64")
            bad = subprocess.run(["sh", str(SCRIPT), "--server"], env=mac_env, capture_output=True, text=True)
            self.assertNotEqual(bad.returncode, 0)
            self.assertIn("Linux-only", bad.stderr)

    def test_rejects_bad_sha256_extra_entries_and_bad_provenance(self):
        archive = make_archive({"reality-ktls": FAKE_BIN})
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            with MockGitHub("reality-ktls-client-linux-x86_64.tar.gz", archive, tamper_sha=True) as bad_sha:
                env = build_env(work / "t1", bad_sha.base, fake_os="Linux", fake_arch="x86_64")
                dest = work / "d1"
                res = subprocess.run(["sh", str(SCRIPT), "--dir", str(dest)],
                                     env=env, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("SHA-256 mismatch", res.stderr)
                self.assertFalse((dest / "reality-ktls").exists())

            bad_tar = make_archive({"reality-ktls": FAKE_BIN, "._reality-ktls": b"junk"})
            with MockGitHub("reality-ktls-client-linux-x86_64.tar.gz", bad_tar) as extra:
                env = build_env(work / "t2", extra.base, fake_os="Linux", fake_arch="x86_64")
                dest = work / "d2"
                res = subprocess.run(["sh", str(SCRIPT), "--dir", str(dest)],
                                     env=env, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("unexpected archive contents", res.stderr)
                self.assertFalse((dest / "reality-ktls").exists())

            with MockGitHub("reality-ktls-client-linux-x86_64.tar.gz", archive) as ok_api:
                env = build_env(work / "t3", ok_api.base, fake_os="Linux", fake_arch="x86_64",
                                with_gh=True, gh_verify_ok=False)
                dest = work / "d3"
                res = subprocess.run(["sh", str(SCRIPT), "--dir", str(dest)],
                                     env=env, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0)
                self.assertFalse((dest / "reality-ktls").exists())

    def test_parses_reordered_asset_json_and_surfaces_curl_error(self):
        archive = make_archive({"reality-ktls": FAKE_BIN})
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            with MockGitHub(
                "reality-ktls-client-linux-x86_64.tar.gz",
                archive,
                reorder_asset_keys=True,
            ) as reordered:
                env = build_env(work / "r1", reordered.base, fake_os="Linux", fake_arch="x86_64")
                dest = work / "d1"
                res = subprocess.run(["sh", str(SCRIPT), "--dir", str(dest)],
                                     env=env, capture_output=True, text=True, check=True)
                self.assertIn("Verified SHA-256 checksum.", res.stdout)

            with MockGitHub(
                "reality-ktls-client-linux-x86_64.tar.gz",
                archive,
                missing_archive=True,
            ) as missing:
                env = build_env(work / "r2", missing.base, fake_os="Linux", fake_arch="x86_64")
                res = subprocess.run(["sh", str(SCRIPT), "--dir", str(work / "d2")],
                                     env=env, capture_output=True, text=True)
                self.assertNotEqual(res.returncode, 0)
                self.assertIn("404", res.stderr)


if __name__ == "__main__":
    unittest.main()
