"""Publish complete private files without replacing any existing name."""
import os
import tempfile
from pathlib import Path


def publish_pdf(destination, data):
    """Publish a complete PDF on a hard-link-capable local filesystem."""
    path = Path(destination)
    if path.suffix.lower() != ".pdf":
        raise ValueError("PDF output must end in .pdf")
    if not data.startswith(b"%PDF-") or b"%%EOF" not in data[-1024:]:
        raise ValueError("Incomplete PDF output")
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="wb", prefix=".remeditrace-pdf-",
                                         suffix=".tmp", dir=path.parent,
                                         delete=False) as stream:
            temporary = Path(stream.name)
            os.fchmod(stream.fileno(), 0o600)
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        # Exclusive publication, including existing symlinks and hard links.
        os.link(temporary, path, follow_symlinks=False)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
    return path
