# SPDX-License-Identifier: Apache-2.0
# Copyright 2025-2026 Quashawn Ashley

"""Coverage-guided Atheris fuzzing harness for VulnParse-Pin parsers and detectors."""

from __future__ import annotations

from pathlib import Path
import sys

import atheris

REPO_ROOT = str(Path(__file__).resolve().parents[1])
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

with atheris.instrument_imports():
    from fuzz.targets import fuzz_one_input


def TestOneInput(data: bytes) -> None:
    """Atheris target entry point invoking VulnParse-Pin offline parser fuzzing."""
    fuzz_one_input(data)


def main() -> None:
    atheris.Setup(sys.argv, TestOneInput)
    atheris.Fuzz()


if __name__ == "__main__":
    main()
