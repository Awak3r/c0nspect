"""Check CI image selection, extraction and Android validation without Docker."""

import json
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

import verify_infinix as ci


SHA = "a" * 40
DIGEST = "sha256:" + "b" * 64
MAIN = "refs/heads/main"
REPO = "ghcr.io/awak3r/c0nspect"


class ImageTests(unittest.TestCase):
    def test_only_unpublished_builds_use_the_local_sha_tag(self):
        for event in ("push", "workflow_dispatch"):
            self.assertEqual(ci.image_ref(event, MAIN, SHA, DIGEST), REPO + "@" + DIGEST)
            for bad in ("", "latest", DIGEST[:-1], DIGEST + "\n"):
                with self.assertRaises(ci.SmokeError):
                    ci.image_ref(event, MAIN, SHA, bad)
        for event, ref in [("pull_request", "refs/pull/42/merge"), ("workflow_dispatch", "refs/heads/dev")]:
            self.assertEqual(ci.image_ref(event, ref, SHA, DIGEST), REPO + ":" + SHA)
        with self.assertRaises(ci.SmokeError):
            ci.image_ref("push", MAIN, "HEAD", DIGEST)
        with self.assertRaises(ci.SmokeError):
            ci.image_ref("unknown", MAIN, SHA, DIGEST)

    @patch("verify_infinix.docker")
    def test_pull_and_extract_from_same_digest_cleanup_on_failure(self, docker):
        image = REPO + "@" + DIGEST
        docker.side_effect = [None, SimpleNamespace(stdout=SHA + "\n"),
                              SimpleNamespace(stdout="c" * 64 + "\n"), ci.SmokeError("copy failed"), None]
        with self.assertRaisesRegex(ci.SmokeError, "copy failed"):
            ci.verify_image(image, SHA)
        commands = [c.args[1:] for c in docker.call_args_list]
        self.assertEqual([c[0] for c in commands], ["pull", "image", "create", "cp", "rm"])
        self.assertTrue(all(c[-1] == image for c in commands[:3]))
        self.assertIn("--pull=never", commands[2])
        self.assertEqual(commands[3][1], "c" * 64 + ":/opt/conspect/android-arm64/conspect")
        self.assertEqual(commands[4][-1], "c" * 64)

    @patch("verify_infinix.docker")
    def test_local_image_never_pulled_or_used_with_wrong_revision(self, docker):
        docker.return_value.stdout = "b" * 40
        with self.assertRaisesRegex(ci.SmokeError, "revision"):
            ci.verify_image(REPO + ":" + SHA, SHA)
        self.assertEqual(docker.call_count, 1)
        self.assertEqual(docker.call_args.args[1:3], ("image", "inspect"))


class BinaryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.binary = Path(temp.name) / "conspect"
        self.binary.write_bytes(b"test input for mocked inspectors")
        self.binary.chmod(0o755)

    def check(self, machine="AArch64", kind="DYN", linker="/system/bin/linker64",
              path="conspect/cmd/conspect", **changes):
        elf = (f"  Class: ELF64\n  Type: {kind} (Position-Independent Executable file)\n"
               f"  Machine: {machine}\n    [Requesting program interpreter: {linker}]\n")
        settings = {"GOOS": "android", "GOARCH": "arm64", "CGO_ENABLED": "0", "-buildmode": "pie", **changes}
        info = json.dumps({"Path": path, "Settings": [{"Key": k, "Value": v} for k, v in settings.items()]})
        with patch.object(ci.subprocess, "check_output", side_effect=[elf, info]):
            return ci.verify_binary(self.binary)

    def test_android_pie_only(self):
        self.assertRegex(self.check(), r"^[0-9a-f]{64}$")
        for change in ({"kind": "EXEC"}, {"machine": "X86-64"}, {"linker": "/lib/ld-linux-aarch64.so.1"},
                       {"GOOS": "linux"}, {"GOARCH": "amd64"}, {"CGO_ENABLED": "1"}, {"-buildmode": "exe"},
                       {"path": "conspect/cmd/conspect-upload"}):
            with self.subTest(change=change), self.assertRaises(ci.SmokeError):
                self.check(**change)

    def test_non_executable_and_symlink_refused_before_inspection(self):
        self.binary.chmod(0o644)
        with self.assertRaises(ci.SmokeError):
            self.check()
        target = self.binary.rename(self.binary.with_suffix(".real"))
        target.chmod(0o755)
        self.binary.symlink_to(target)
        with self.assertRaises(ci.SmokeError):
            self.check()


class WorkflowTests(unittest.TestCase):
    def test_digest_to_smoke_and_no_vps_fallback(self):
        root = Path(__file__).resolve().parents[2]
        dockerfile = (root / "Dockerfile").read_text()
        self.assertIn("GOOS=android GOARCH=arm64 CGO_ENABLED=0", dockerfile)
        self.assertIn("-buildmode=pie", dockerfile)
        self.assertIn(ci.PAYLOAD, dockerfile)
        workflow = (root / ".github/workflows/ci.yml").read_text()
        image, rest = workflow.split("\n  deploy:\n")
        deploy = rest.split("\n  timings:\n")[0]
        self.assertIn("IMAGE_DIGEST: ${{ steps.build.outputs.digest }}", image)
        self.assertIn("python3 .github/scripts/verify_infinix.py", image)
        self.assertIn("SMOKE_IMAGE: ${{ steps.infinix.outputs.image }}", image)
        self.assertIn("needs: [plan, checks, image]", deploy)
        self.assertIn("environment: production", deploy)
        self.assertIn("IMAGE_DIGEST: ${{ needs.image.outputs.digest }}", deploy)
        self.assertIn('deploy/release.py infinix --image "$IMAGE@$IMAGE_DIGEST" --revision "$GITHUB_SHA"', deploy)
        for forbidden in ("DEPLOY_", "secrets.", "deploy.py", "ssh ", "scp ", "continue-on-error", "legacy-compose"):
            self.assertNotIn(forbidden, deploy)