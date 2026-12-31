"""Ubuntu kernel package database inventory, not kernel attestation."""

import re
import subprocess


def _query(args: list[str]) -> str | None:
    try:
        result = subprocess.run(
            ["dpkg-query", *args], capture_output=True, text=True,
            encoding="utf-8", errors="replace", timeout=10, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        return None
    output = result.stdout.strip()
    return output if not result.returncode and output and "\n" not in output else None


def collect_ubuntu_packages(release: str) -> tuple[dict, list[str]]:
    """Find installed image metadata; signed-image source can be a wrapper."""
    metadata = {
        "boot_image_package": None,
        "boot_image_version": None,
        "boot_image_source_package": None,
        "boot_image_source_version": None,
    }
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.+_-]{0,254}", release):
        return metadata, ["Invalid kernel release for package query"]
    image = f"/boot/vmlinuz-{release}"
    owner = _query(["-S", "--", image])
    if owner is None or not owner.endswith(": " + image):
        return metadata, ["Ubuntu boot image package ownership unavailable"]
    package = owner[:-(len(image) + 2)]
    if package.split(":")[0] not in {
        f"linux-image-{release}", f"linux-image-unsigned-{release}",
    } or not re.fullmatch(r"[a-z0-9.+-]+(?::[a-z0-9-]+)?", package):
        return metadata, ["Ubuntu boot image package ownership ambiguous or unexpected"]
    fields = _query([
        "-W", "-f=${Status}\t${Version}\t${source:Package}\t${source:Version}\n",
        "--", package,
    ])
    parts = fields.split("\t") if fields else []
    if len(parts) != 4 or parts[0] != "install ok installed" or not all(parts[1:]):
        return metadata, ["Ubuntu installed image package metadata incomplete"]
    metadata.update(zip(metadata, (package, *parts[1:])))
    return metadata, []
