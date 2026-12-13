"""Local trusted filesystem support. MIT. Francisco Angulo de Lafuente."""

import os
import hashlib
from pathlib import Path
import tempfile
from contextlib import contextmanager


def require(ok):
    if not ok:
        raise ValueError("File transaction refused")


def fingerprint(path):
    with open(path, "rb") as f:
        return hashlib.file_digest(f, "sha384").digest()


@contextmanager
def stage(dest):
    """Use a private destination directory on a filesystem with hard links."""
    dest = Path(dest)
    require(not os.path.lexists(dest))
    fd, name = tempfile.mkstemp(prefix=".qg-stage-", dir=dest.parent)
    try:
        with os.fdopen(fd, "wb") as stream:
            yield stream
            stream.flush()
            os.fsync(stream.fileno())
        os.link(name, dest)  # Atomic no-replace. Never overwrite another writer.
    finally:
        Path(name).unlink(missing_ok=True)
