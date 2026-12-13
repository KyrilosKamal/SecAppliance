"""Best-effort private file permissions + atomic writes (DATA-01).

Scan data (database, reports, logs, enrichment caches) can reveal a
target's vulnerabilities, so on POSIX the data directory is kept
owner-only (0700) and the files in it owner-only (0600). Tightening is
best-effort: a directory the operator pre-created with broader
permissions is chmodded when possible and a warning is logged when it
is not — the scan is never aborted over permissions, and the warning
means the broader access is stated, not silent. On Windows the mode
bits are meaningless and every helper is a no-op (NTFS ACLs govern).
"""
import os
import stat
import tempfile
from pathlib import Path

from utils.logger import logger

_DIR_MODE = 0o700
_FILE_MODE = 0o600


def _ensure_mode(path: Path, mode: int, kind: str) -> bool:
    """Tighten ``path`` to ``mode`` on POSIX; warn (never raise) on failure."""
    if os.name == "nt":
        return True
    try:
        current = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        # Missing (or unstatable) path: nothing to tighten yet.
        return True
    if current == mode:
        return True
    try:
        path.chmod(mode)
    except OSError as exc:
        logger.warning(
            f"Could not tighten permissions on {kind} {path} "
            f"(mode {current:04o}, wanted {mode:04o}): {exc}. "
            "Other local users may be able to read scan data there."
        )
        return False
    try:
        applied = stat.S_IMODE(path.stat().st_mode)
    except OSError:
        return True
    if applied != mode:
        logger.warning(
            f"Permissions on {kind} {path} are {applied:04o} after "
            f"chmod, wanted {mode:04o}. Other local users may be able "
            "to read scan data there."
        )
        return False
    return True


def ensure_private_dir(path) -> bool:
    """Make an existing directory owner-only (0700) where POSIX allows."""
    if os.name == "nt":  # check before Path(): mode bits are meaningless
        return True
    return _ensure_mode(Path(path), _DIR_MODE, "data directory")


def ensure_private_file(path) -> bool:
    """Make an existing file owner-only (0600) where POSIX allows."""
    if os.name == "nt":
        return True
    return _ensure_mode(Path(path), _FILE_MODE, "file")


def atomic_write_stream(path, chunks) -> Path:
    """Write text ``chunks`` to ``path`` atomically, owner-only on POSIX.

    Streaming form of :func:`atomic_write_text` (PERF-02): the chunks
    are written to a temporary file in the same directory as they are
    produced, so a large report never exists as one in-memory string.
    The temporary file is flushed/fsynced and chmodded 0600, and only
    then moved over the final name with ``os.replace``. A failure at
    any point — including the chunk producer raising mid-stream —
    removes the temporary file and leaves either no final file or the
    previous complete one, never a truncated report that looks
    finished.
    """
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    handle = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=str(target.parent),
        prefix=f".{target.name}.", suffix=".tmp", delete=False,
    )
    temporary = Path(handle.name)
    try:
        with handle:
            for chunk in chunks:
                handle.write(chunk)
            handle.flush()
            os.fsync(handle.fileno())
        ensure_private_file(temporary)
        os.replace(temporary, target)
    except BaseException:
        try:
            temporary.unlink()
        except OSError:
            pass
        raise
    return target


def atomic_write_text(path, content: str) -> Path:
    """Write ``content`` to ``path`` atomically, owner-only on POSIX.

    See :func:`atomic_write_stream` for the atomicity contract.
    """
    return atomic_write_stream(path, (content,))
