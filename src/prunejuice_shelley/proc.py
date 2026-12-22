"""The one place a process is started (ssh, security, op). Tests replace `RUN`; nothing else spawns."""

from __future__ import annotations

import subprocess

TIMEOUT = 30.0


def _run(argv: list[str], *, input: bytes | None = None, timeout: float = TIMEOUT):
    return subprocess.run(argv, input=input, capture_output=True, timeout=timeout, check=False)


RUN = _run  # test seam: callable(argv, input=bytes|None, timeout=float) -> CompletedProcess[bytes]


def run(argv: list[str], *, input: bytes | None = None, timeout: float = TIMEOUT):
    return RUN(argv, input=input, timeout=timeout)
