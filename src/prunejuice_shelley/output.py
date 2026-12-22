"""The sink for what a shelley action prints: every token read or minted during the action is replaced.

`guarded(run)` wraps an action's `run`. It opens a registry in `secrets`; each token resolved or minted
registers itself. While the action runs, `sys.stdout` and `sys.stderr` are buffered; on the way out the
buffers are written with every registered token replaced by `[token]`, and a `PrjError` raised by the action
is rebuilt the same way. An unexpected exception is reduced to its type name, and its traceback is dropped.

What it does NOT cover: direct file-descriptor writes, and anything printed outside the action by argparse or
prj core (such as an argument value the user typed). Actions must print through `print`/`sys.stdout`.
"""

from __future__ import annotations

import contextlib
import io
import json
import sys
from collections.abc import Callable, Iterable

from prunejuice.errors import PrjError

from . import secrets

PLACEHOLDER = "[token]"
FRAGMENT = 24  # the shortest head or tail of a long token that is redacted on its own


def redactor(tokens: Iterable[str]) -> Callable[[str], str]:
    """A function replacing every token (plain and JSON-escaped) in text; identity when there are none."""
    forms = set()
    for token in tokens:
        if len(token) < secrets.MIN_TOKEN:
            continue
        forms |= {token, json.dumps(token)[1:-1]}
        if len(token) >= 2 * FRAGMENT:  # a token cut by a limit elsewhere leaves its head or its tail
            forms |= {token[:FRAGMENT], token[-FRAGMENT:]}
    forms = sorted(forms, key=len, reverse=True)

    def redact(text: str) -> str:
        for form in forms:
            text = text.replace(form, PLACEHOLDER)
        return text

    return redact


def scrub_error(exc: PrjError, redact: Callable[[str], str]) -> PrjError:
    clean = PrjError(
        redact(exc.code),
        redact(exc.message),
        hint=redact(exc.hint),
        exit=exc.exit,
        subject=redact(exc.subject),
        details=[redact(d) for d in exc.details],
    )
    clean.__cause__ = None
    return clean


def guarded(run: Callable) -> Callable:
    def wrapper(*args, **kwargs):
        out, err = io.StringIO(), io.StringIO()
        failure: PrjError | None = None
        result = None
        pinned = secrets.open_registry()
        try:
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                result = run(*args, **kwargs)
        except PrjError as exc:
            failure = exc
        except (KeyboardInterrupt, SystemExit, BrokenPipeError):
            raise
        except Exception as exc:  # the type only: a message could carry the token
            failure = PrjError("plugin-crashed", f"shelley: {type(exc).__name__}", exit=1)
        finally:
            redact = redactor(secrets.registered())
            secrets.close_registry(pinned)
            sys.stdout.write(redact(out.getvalue()))
            sys.stderr.write(redact(err.getvalue()))
        if failure is not None:
            raise scrub_error(failure, redact) from None
        return result

    return wrapper
