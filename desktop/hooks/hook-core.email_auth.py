"""Collect the CPython compatibility DLLs used by Windows extension wheels."""

import sys
from pathlib import Path

runtime = Path(sys.base_prefix)
binaries = [
    (str(path), ".")
    for path in (runtime / "python3.dll", runtime / "abi3t-compat/python3t.dll")
    if path.is_file()
]
