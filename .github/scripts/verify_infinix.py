"""Verify the phone executable inside the exact image used for Linux smoke."""

import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from smoke_image import PLATFORM, SmokeError, docker


REPOSITORY = "ghcr.io/awak3r/c0nspect"
PAYLOAD = "/opt/conspect/android-arm64/conspect"


def image_ref(event, ref, revision, digest):
    if not ref or not re.fullmatch(r"[0-9a-f]{40}", revision):
        raise SmokeError("Missing ref or invalid Git revision.")
    if event == "pull_request" or (event == "workflow_dispatch" and ref != "refs/heads/main"):
        return f"{REPOSITORY}:{revision}"
    if (event not in {"push", "workflow_dispatch"} or ref != "refs/heads/main"
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)):
        raise SmokeError("A main build must supply an immutable GHCR digest.")
    return f"{REPOSITORY}@{digest}"


def verify_binary(path):
    if path.is_symlink() or not path.is_file() or not os.access(path, os.X_OK):
        raise SmokeError("Missing regular executable Android payload.")
    options = dict(text=True, timeout=30, stderr=subprocess.PIPE, env=dict(os.environ, LC_ALL="C"))
    elf = subprocess.check_output(["readelf", "-hlW", str(path)], **options)
    if (not re.search(r"^\s*Class:\s+ELF64\s*$", elf, re.M)
            or not re.search(r"^\s*Machine:\s+AArch64\s*$", elf, re.M)
            or not re.search(r"^\s*Type:\s+DYN\b", elf, re.M)
            or "[Requesting program interpreter: /system/bin/linker64]" not in elf):
        raise SmokeError("Expected an Android arm64 PIE with the system linker.")
    info = json.loads(subprocess.check_output(["go", "version", "-m", "-json", str(path)], **options))
    settings = {item["Key"]: item["Value"] for item in info["Settings"]}
    required = {"GOOS": "android", "GOARCH": "arm64", "CGO_ENABLED": "0", "-buildmode": "pie"}
    if info["Path"] != "conspect/cmd/conspect" or not required.items() <= settings.items():
        raise SmokeError("Unexpected Go entrypoint or Android build settings.")
    with path.open("rb") as binary:
        return hashlib.file_digest(binary, "sha256").hexdigest()


def verify_image(image, revision):
    if "@" in image:
        docker("Pull published digest", "pull", "--platform", PLATFORM, image, timeout=180)
    label = docker("Inspect release revision", "image", "inspect", "--format",
                   '{{ index .Config.Labels "org.opencontainers.image.revision" }}', image)
    if label.stdout.strip() != revision:
        raise SmokeError("Image revision label does not match the checkout.")
    with tempfile.TemporaryDirectory(prefix="conspect-android-") as directory:
        target = Path(directory) / "conspect"
        container = docker("Create stopped container", "create", "--pull=never", "--network=none", image).stdout.strip()
        if not re.fullmatch(r"[0-9a-f]{64}", container):
            raise SmokeError("Unexpected Docker container ID.")
        try:
            docker("Extract Android binary", "cp", f"{container}:{PAYLOAD}", str(target))
            print("Verified Android arm64 PIE sha256:" + verify_binary(target))
        finally:
            docker("Remove stopped container", "rm", "-v", container)


if __name__ == "__main__":
    try:
        sha = os.environ["GITHUB_SHA"]
        reference = image_ref(os.environ["GITHUB_EVENT_NAME"], os.environ["GITHUB_REF"],
                              sha, os.environ["IMAGE_DIGEST"])
        verify_image(reference, sha)
        with open(os.environ["GITHUB_OUTPUT"], "a", encoding="utf-8") as output:
            print(f"image={reference}", file=output)
    except SmokeError as error:
        sys.exit(str(error))
    except (KeyError, OSError, ValueError, subprocess.SubprocessError):
        sys.exit("Could not inspect Android image or build metadata.")