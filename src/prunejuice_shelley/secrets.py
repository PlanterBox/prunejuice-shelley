"""The token: a `secret-ref` only, resolved at the moment of use, pinned for redaction, never printed.

The Shelley token reaches port 9999 and so is root-equivalent on the VM. It is read from its reference
(`env:NAME`, `keychain:service/account`, `op://vault/item/field`) and held in memory for one action. Every
token read or minted during an action is registered here so the output sink can replace it.
"""

from __future__ import annotations

import contextvars
import os
import re
import subprocess

from prunejuice.catalog.kinds import secret_ref_ok

from . import proc
from .errors import EXIT_API, EXIT_USAGE, Failure

MIN_TOKEN = 20  # shorter is refused as malformed: redacting a short string would corrupt the output
KEYCHAIN_SERVICE = "prj-shelley"
VM_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
TOKEN_RE = re.compile(r"[!-~]+")
MINT_TOKEN_RE = re.compile(r"\b(exe[0-9]\.[A-Za-z0-9_.~+/=-]{16,})")

_SEEN: contextvars.ContextVar[set[str] | None] = contextvars.ContextVar("shelley_tokens", default=None)


def open_registry() -> contextvars.Token:
    return _SEEN.set(set())


def close_registry(pinned: contextvars.Token) -> set[str]:
    seen = _SEEN.get() or set()
    _SEEN.reset(pinned)
    return seen


def register(token: str) -> None:
    seen = _SEEN.get()
    if seen is not None and token:
        seen.add(token)


def registered() -> set[str]:
    return set(_SEEN.get() or ())


def vm_problem(vm: object) -> str | None:
    if not isinstance(vm, str) or not VM_RE.fullmatch(vm):
        return "a VM name is lowercase letters, digits and '-' (1-63 characters)"
    return None


def default_ref(vm: str) -> str:
    return f"keychain:{KEYCHAIN_SERVICE}/{vm}"


def ref_problem(ref: str) -> str | None:
    if not secret_ref_ok(ref):
        return "a token reference is env:NAME, keychain:service/account or op://vault/item/field"
    return None


def _clean(raw: str, ref: str) -> str:
    token = raw.strip()
    if not token:
        raise Failure(f"the token reference {ref} gave nothing", EXIT_API)
    if not TOKEN_RE.fullmatch(token):
        raise Failure(f"the token behind {ref} has characters that are not allowed in a header", EXIT_API)
    if len(token) < MIN_TOKEN:
        raise Failure(f"the token behind {ref} is malformed (shorter than {MIN_TOKEN} characters)", EXIT_API)
    register(token)
    return token


def resolve(ref: str) -> str:
    """The token a reference points to. The value is registered for redaction and never put in a message."""
    if (problem := ref_problem(ref)) is not None:
        raise Failure(f"bad token reference: {problem}", EXIT_USAGE)
    if ref.startswith("env:"):
        value = os.environ.get(ref[4:], "")
        if not value:
            raise Failure(f"the environment variable {ref[4:]} is not set", EXIT_API)
        return _clean(value, ref)
    if ref.startswith("keychain:"):
        service, _, account = ref[len("keychain:") :].partition("/")
        argv = ["security", "find-generic-password", "-s", service, "-a", account, "-w"]
    else:
        argv = ["op", "read", ref]
    try:
        done = proc.run(argv)
    except (OSError, subprocess.SubprocessError) as exc:
        raise Failure(f"could not read {ref}: {type(exc).__name__}", EXIT_API) from None
    if done.returncode != 0:
        hint = " (store it with `prj shelley token <vm> --write`)" if ref.startswith("keychain:") else ""
        raise Failure(f"no token at {ref}{hint}", EXIT_API)
    return _clean(done.stdout.decode("utf-8", "replace"), ref)


def source(ref: str) -> dict:
    """Whether a reference currently resolves, without keeping or showing the value."""
    try:
        resolve(ref)
    except Failure as exc:
        return {"ref": ref, "found": False, "problem": str(exc)}
    return {"ref": ref, "found": True}


def mint_argv(vm: str) -> list[str]:
    return ["ssh", "exe.dev", "ssh-key", "generate-api-key", f"--vm={vm}", "--ports=9999", "--label=prj"]


def extract_token(output: str) -> str | None:
    """The token in the output of `generate-api-key`: a lone token, or the first token-shaped word."""
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if len(lines) == 1 and TOKEN_RE.fullmatch(lines[0]) and len(lines[0]) >= MIN_TOKEN:
        return lines[0]
    match = MINT_TOKEN_RE.search(output)
    return match.group(1) if match else None


def mint(vm: str) -> str:
    """Mint a VM-scoped token (port 9999, label `prj`) through the exe.dev CLI. Returns the token."""
    try:
        done = proc.run(mint_argv(vm))
    except (OSError, subprocess.SubprocessError) as exc:
        raise Failure(f"could not run ssh exe.dev: {type(exc).__name__}", EXIT_API) from None
    text = done.stdout.decode("utf-8", "replace")
    token = extract_token(text)
    if token:
        register(token)
    if done.returncode != 0:
        raise Failure(f"ssh exe.dev ssh-key generate-api-key failed (exit {done.returncode})", EXIT_API)
    if token is None:
        raise Failure("could not find the token in the output of generate-api-key (not shown)", EXIT_API)
    return _clean(token, "the generated token")


def store(vm: str, token: str) -> None:
    """Save into the Keychain at `keychain:prj-shelley/<vm>`. The token goes to `security -i` on stdin, never
    on a command line (a process list would show it)."""
    command = f"add-generic-password -U -s {KEYCHAIN_SERVICE} -a {vm} -w {token}\n"
    try:
        done = proc.run(["security", "-i"], input=command.encode())
    except (OSError, subprocess.SubprocessError) as exc:
        raise Failure(f"could not run security: {type(exc).__name__}", EXIT_API) from None
    if done.returncode != 0:
        raise Failure(f"the Keychain refused the token (security exit {done.returncode})", EXIT_API)
