"""Local signing: a short-lived, port-limited token signed by an SSH key, minted per run, never stored.

    token = "exe0." + b64url(PERMS) + "." + b64url(SSHSIG blob)
    PERMS = {"exp": <now + 300>, "ports": [9999]}            (compact JSON; `exp` is always set)
    SIG   = ssh-keygen -Y sign -f <public key file> -n v0@<vm>.exe.xyz     (PERMS on stdin)

The key is a PUBLIC key file, so ssh-keygen signs through ssh-agent and prj never reads a private
key. It must be
registered on the exe.dev account (prj cannot check that); a dedicated key (`ssh-key add`) lets one revocation
kill every token it signed. See https://exe.dev/docs/https-api-local-key.md and
https://exe.dev/docs/https-api.md#granular-permissions. Untested against a live VM (P-SHELLEY).
"""

from __future__ import annotations

import base64
import json
import os
import re
import subprocess
import time

from . import proc, secrets
from .errors import EXIT_API, Failure

LIFETIME = 300  # seconds; the token always carries `exp`
PORTS = [9999]
NOW = time.time  # test seam
ARMOR = re.compile(r"-----(BEGIN|END) SSH SIGNATURE-----")


def b64url(raw: str) -> str:
    """base64 text -> base64url: strip `=` and newlines, map `+/` to `-_`."""
    return raw.replace("\n", "").replace("\r", "").replace("=", "").replace("+", "-").replace("/", "_")


def perms_json(now: float) -> str:
    return json.dumps({"exp": int(now) + LIFETIME, "ports": PORTS}, separators=(",", ":"))


def namespace(vm: str) -> str:
    return f"v0@{vm}.exe.xyz"


def sign_argv(key: str, vm: str) -> list[str]:
    return ["ssh-keygen", "-Y", "sign", "-f", key, "-n", namespace(vm)]


def mint(vm: str, key: str) -> str:
    """A fresh token for `vm`, signed with the public key file `key`. Registered for redaction."""
    key = os.path.expanduser(key)
    perms = perms_json(NOW())
    try:
        done = proc.run(sign_argv(key, vm), input=perms.encode())
    except (OSError, subprocess.SubprocessError) as exc:
        raise Failure(f"could not run ssh-keygen: {type(exc).__name__}", EXIT_API) from None
    if done.returncode != 0:
        raise Failure(
            f"ssh-keygen could not sign with {key} (exit {done.returncode}); is the key loaded in ssh-agent?",
            EXIT_API,
        )
    armored = done.stdout.decode("ascii", "replace")
    body = "".join(line for line in armored.splitlines() if line.strip() and not ARMOR.search(line))
    if not ARMOR.search(armored) or not body:
        raise Failure("ssh-keygen gave no signature", EXIT_API)
    # PERMS is plain JSON, so it is base64-encoded first; the armor body is already base64 of the blob.
    token = f"exe0.{b64url(base64.b64encode(perms.encode()).decode())}.{b64url(body)}"
    secrets.register(token)
    return token


def key_problem(value: object) -> str | None:
    if not isinstance(value, str) or not value or "\n" in value:
        return "a path to an SSH public key file (so ssh-agent signs; prj never reads a private key)"
    if value.endswith(("id_rsa", "id_ed25519", "id_ecdsa")):
        return "point at the PUBLIC key file (.pub), not the private key"
    return None
