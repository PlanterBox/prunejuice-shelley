"""Shared failure type: stop with a message and an exit code."""

from __future__ import annotations

EXIT_USAGE = 2  # refused or bad usage: missing property, no token reference, bad flags
EXIT_API = 3  # API, transport, auth or tooling failure
EXIT_REFUSED = 4  # a write that refused one or more targets (ADR-040 §7)


class Failure(Exception):
    """Stop with a message. Exit 2 = refused or bad usage, 3 = API, auth or tooling failure."""

    def __init__(self, message: str, code: int = EXIT_USAGE):
        super().__init__(message)
        self.code = code
