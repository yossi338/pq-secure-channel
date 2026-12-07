"""pytest setup for c/tests: makes pqc_ctypes importable and provides the shared library.

Build first:  make -C c      (or run everything:  make -C c test)
The tests are skipped when the library has not been built.
"""
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

import pqc_ctypes  # noqa: E402


@pytest.fixture(scope="session")
def clib():
    path = pqc_ctypes.lib_path()
    if not path.exists():
        pytest.skip(f"{path} not built (run: make -C c)")
    return pqc_ctypes.load()
