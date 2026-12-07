"""Pytest bootstrap and shared fixtures.

The suite is plain pytest (no pytest-asyncio): async test bodies are driven
through ``helpers.run`` so each coroutine gets its own event loop.
"""
import shutil
import sys
import uuid
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

#: Scratch directory for per-test files, kept inside the repository so the suite
#: also works on hosts where the system temp directory is not writable.
SCRATCH = ROOT / "tests_scratch"


@pytest.fixture()
def workdir():
    """A private, auto-cleaned directory for one test's files."""
    path = SCRATCH / uuid.uuid4().hex
    path.mkdir(parents=True, exist_ok=True)
    try:
        yield path
    finally:
        shutil.rmtree(path, ignore_errors=True)