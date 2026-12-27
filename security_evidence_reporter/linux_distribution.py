"""Read-only Linux distribution identification.

Distribution family is a hint, not verified compatibility.
No commands are executed and no files are modified.
"""

from dataclasses import dataclass
import platform
import re


VALID_ID = re.compile(r"[a-z0-9._-]+")

FAMILY_HINTS = {
    "fedora": "fedora",
    "ubuntu": "debian",
    "debian": "debian",
    "arch": "arch",
}


@dataclass(frozen=True)
class DistributionProfile:
    distro_id: str
    id_like: tuple[str, ...]
    version_id: str
    family_hint: str
    detection_status: str

    @property
    def compatibility_status(self) -> str:
        return "not_evaluated"


def _valid_id(value):
    if not isinstance(value, str):
        return None
    if len(value) > 64 or not VALID_ID.fullmatch(value):
        return None
    return value


def identify_distribution(os_name=None) -> DistributionProfile:
    """Identify a Linux distro without asserting support."""

    if os_name is None:
        os_name = platform.system()

    if os_name != "Linux":
        return DistributionProfile(
            "unknown", (), "", "unknown", "not_applicable"
        )

    try:
        values = platform.freedesktop_os_release()
    except OSError:
        return DistributionProfile(
            "unknown", (), "", "unknown", "unavailable"
        )

    distro_id = _valid_id(values.get("ID", "linux"))

    if distro_id is None:
        return DistributionProfile(
            "unknown", (), "", "unknown", "invalid_id"
        )

    raw_like = values.get("ID_LIKE", "")
    if not isinstance(raw_like, str):
        raw_like = ""

    id_like = tuple(
        part
        for part in raw_like.split()
        if _valid_id(part) is not None
    )

    version = values.get("VERSION_ID", "")
    if (
        not isinstance(version, str)
        or len(version) > 64
        or not version.isprintable()
    ):
        version = ""

    family = "unknown"

    for candidate in (distro_id, *id_like):
        if candidate in FAMILY_HINTS:
            family = FAMILY_HINTS[candidate]
            break

    status = (
        "generic"
        if distro_id == "linux"
        else "identified"
    )

    return DistributionProfile(
        distro_id,
        id_like,
        version,
        family,
        status,
    )
