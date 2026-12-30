"""The Infinix gate must fail without reaching the retired Compose release."""

import io
from contextlib import redirect_stderr
from unittest.mock import patch
import unittest

import release


IMAGE = "ghcr.io/awak3r/c0nspect@sha256:" + "a" * 64
REVISION = "b" * 40


class InfinixGateTests(unittest.TestCase):
    def gate(self, image=IMAGE, revision=REVISION):
        argv = ["release.py", "infinix", "--image", image, "--revision", revision]
        errors = io.StringIO()
        with (patch.object(release.sys, "argv", argv), redirect_stderr(errors),
              patch.object(release, "release") as compose,
              patch.object(release, "create_backup") as backup,
              patch.object(release.subprocess, "run") as command,
              patch.object(release.sys, "stdin") as stdin):
            self.assertEqual(release.main(), 1)
            compose.assert_not_called()
            backup.assert_not_called()
            command.assert_not_called()
            stdin.readline.assert_not_called()
        return errors.getvalue()

    def test_valid_digest_still_requires_verified_phone_backup(self):
        self.assertIn("verified Infinix backup", self.gate())

    def test_tag_wrong_repository_bad_digest_or_revision_rejected_first(self):
        for image, revision in [(IMAGE.split("@")[0] + ":" + REVISION, REVISION),
                                (IMAGE.replace("awak3r", "other"), REVISION),
                                (IMAGE[:-1], REVISION), (IMAGE, "HEAD")]:
            with self.subTest(image=image, revision=revision):
                self.assertIn("immutable", self.gate(image, revision))