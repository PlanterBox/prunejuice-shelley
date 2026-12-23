"""A minimal Shelley client over two transports: HTTPS through the exe.dev proxy, or ssh to the unix socket.

Every request carries `X-Shelley-Request: 1`. The token goes only in the `X-Exedev-Authorization` header of
the HTTPS transport; it is never put in a message, a URL or an exception. Timeouts are bounded and only
reads are retried: a repeated POST would answer 409 and a repeated PUT is a second write.
"""

from __future__ import annotations

import json
import shlex
import subprocess
import time
from typing import Protocol
from urllib.parse import quote

import httpx

from . import __version__, proc

HOST_SUFFIX = "shelley.exe.xyz"
SOCKET = "~/.config/shelley/shelley.sock"
TIMEOUT = httpx.Timeout(20.0, connect=5.0)
ATTEMPTS = 3
SSH_TIMEOUT = 30.0


class ApiError(Exception):
    """A failed Shelley call. `status` is the HTTP status (0 for a transport failure)."""

    def __init__(self, message: str, *, status: int = 0):
        super().__init__(message)
        self.status = status


def encode(payload) -> bytes:
    """The serialized request body, exactly as it is sent (and as the plan counts it)."""
    return json.dumps(payload, ensure_ascii=False).encode()


def _token_safe(value: str, length: int) -> str:
    """Text from the server that goes into the marker: short, no whitespace or comment terminators."""
    return "".join(c for c in value[:length] if c.isalnum() or c in "._-") or "unknown"


class Transport(Protocol):
    def request(self, method: str, path: str, body: bytes | None) -> tuple[int, bytes]: ...

    def close(self) -> None: ...


class HttpsTransport:
    """`https://<vm>.shelley.exe.xyz`, bearer token in X-Exedev-Authorization."""

    def __init__(self, vm: str, token: str, *, transport: httpx.BaseTransport | None = None):
        self.vm = vm
        self._http = httpx.Client(
            base_url=f"https://{vm}.{HOST_SUFFIX}",
            headers={
                "X-Exedev-Authorization": f"Bearer {token}",
                "X-Shelley-Request": "1",
                "User-Agent": f"prunejuice-shelley/{__version__}",
            },
            follow_redirects=False,
            timeout=TIMEOUT,
            transport=transport,
            trust_env=False,
        )

    def request(self, method: str, path: str, body: bytes | None) -> tuple[int, bytes]:
        headers = {"Content-Type": "application/json"} if body is not None else {}
        try:
            response = self._http.request(method, path, content=body, headers=headers)
        except httpx.TransportError as exc:  # the type only: a message could carry request details
            raise ApiError(f"{method} {path.split('?')[0]} failed: {type(exc).__name__}") from None
        return response.status_code, response.content

    def close(self) -> None:
        self._http.close()


def ssh_argv(vm: str, method: str, path: str, has_body: bool) -> list[str]:
    """ssh to the VM and curl the unix socket (`$SHELLEY_SOCKET` is unset in a non-interactive session)."""
    curl = [
        "curl",
        "-sS",
        "--max-time",
        "20",
        "--unix-socket",
        SOCKET,  # left to the remote shell, so `~` is the VM user's home
        "-H",
        "X-Shelley-Request: 1",
        "-H",
        "Content-Type: application/json",
        "-X",
        method,
        "-w",
        "\n%{http_code}",
    ]
    if has_body:
        curl += ["--data-binary", "@-"]
    curl.append("http://localhost" + path)
    remote = " ".join(part if part == SOCKET else shlex.quote(part) for part in curl)
    return ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10", f"{vm}.exe.xyz", remote]


class SshTransport:
    """The fallback: no token, the human's ssh key reaches the socket."""

    def __init__(self, vm: str):
        self.vm = vm

    def request(self, method: str, path: str, body: bytes | None) -> tuple[int, bytes]:
        argv = ssh_argv(self.vm, method, path, body is not None)
        try:
            done = proc.run(argv, input=body, timeout=SSH_TIMEOUT)
        except (OSError, subprocess.SubprocessError) as exc:
            raise ApiError(f"{method} {path.split('?')[0]} failed: ssh {type(exc).__name__}") from None
        if done.returncode != 0:
            raise ApiError(f"{method} {path.split('?')[0]} failed: ssh exit {done.returncode}")
        payload, _, code = done.stdout.rpartition(b"\n")
        if not code.strip().isdigit():
            raise ApiError(f"{method} {path.split('?')[0]} failed: no HTTP status from curl")
        return int(code), payload

    def close(self) -> None:
        pass


class Client:
    def __init__(self, transport: Transport, *, token: str = "", sleep=time.sleep):
        self._t = transport
        self._token = token
        self._sleep = sleep

    def close(self) -> None:
        self._t.close()

    def _send(self, method: str, path: str, payload=None, *, retry: bool = False):
        body = None if payload is None else encode(payload)
        attempts = ATTEMPTS if retry else 1
        for attempt in range(attempts):
            last = attempt == attempts - 1
            try:
                status, content = self._t.request(method, path, body)
            except ApiError:
                if last:
                    raise
            else:
                if status in (502, 503, 504) and not last:
                    pass
                elif 200 <= status < 300:
                    return status, content
                else:
                    raise self._error(method, path, status, content)
            self._sleep(0.5 * 2**attempt)
        raise AssertionError("unreachable")

    def _error(self, method: str, path: str, status: int, content: bytes) -> ApiError:
        try:
            body = json.loads(content)
            message = str(body.get("error") or body.get("message") or "")
        except (ValueError, AttributeError):
            message = ""
        message = self.scrub(message)
        where = path.split("?")[0]
        detail = f": {message[:200]}" if message else ""
        return ApiError(f"{method} {where} failed: HTTP {status}{detail}", status=status)

    def scrub(self, text: str) -> str:
        """Server text with the token replaced, BEFORE any truncation (a cut token is a fragment)."""
        return text.replace(self._token, "[token]") if self._token else text

    def _json(self, content: bytes, what: str):
        try:
            return json.loads(content)
        except ValueError:
            raise ApiError(f"{what}: the API answered something that is not JSON") from None

    # --- reads ---
    def profiles(self) -> list[dict]:
        data = self._json(self._send("GET", "/api/profiles", retry=True)[1], "profiles")
        if not isinstance(data, list) or not all(
            isinstance(p, dict) and isinstance(p.get("name"), str) for p in data
        ):
            raise ApiError("profiles: unexpected response")
        return data

    def tools(self) -> list[str]:
        """`GET /api/tools` is exactly {"tools": [{"name", "summary", "default_on"}, ...]}; anything else is
        refused, not guessed at."""
        data = self._json(self._send("GET", "/api/tools", retry=True)[1], "tools")
        items = data.get("tools") if isinstance(data, dict) and set(data) == {"tools"} else None
        ok = isinstance(items, list) and all(
            isinstance(i, dict)
            and isinstance(i.get("name"), str)
            and set(i) <= {"name", "summary", "default_on"}
            and isinstance(i.get("summary", ""), str)
            and isinstance(i.get("default_on", False), bool)
            for i in items
        )
        if not ok:
            raise ApiError('tools: unexpected shape; expected {"tools":[{"name","summary","default_on"}]}')
        return [i["name"] for i in items]

    def default_template(self) -> str:
        # Shelley ignores a `profile` parameter: this is always the running binary's built-in template.
        data = self._json(self._send("GET", "/api/system-prompt", retry=True)[1], "default")
        if not isinstance(data, dict) or not isinstance(data.get("template"), str):
            raise ApiError("system-prompt: unexpected response")
        return data["template"]

    def version(self) -> dict:
        """`GET /version` ({version, tag, commit, ...}); an unknown build is tag "unknown"."""
        try:
            data = self._json(self._send("GET", "/version", retry=True)[1], "version")
        except ApiError as exc:
            if exc.status != 404:
                raise
            data = {}
        data = data if isinstance(data, dict) else {}
        tag = data.get("tag") if isinstance(data.get("tag"), str) else ""
        commit = data.get("commit") if isinstance(data.get("commit"), str) else ""
        return {"tag": _token_safe(tag, 40), "commit": _token_safe(commit, 7)}

    def check_template(self, template: str) -> str | None:
        """The dry run: None when Shelley would accept the template, else its error as one line
        (`line N, column M: message`)."""
        data = self._json(self._send("POST", "/api/system-prompt/check", {"template": template})[1], "check")
        if not isinstance(data, dict) or "error" not in data:
            raise ApiError("system-prompt/check: unexpected response")
        error = data["error"]
        if error in (None, ""):
            return None
        if isinstance(error, dict):
            where = ", ".join(f"{k} {error[k]}" for k in ("line", "column") if isinstance(error.get(k), int))
            text = self.scrub(str(error.get("message", "")))[:300]
            return f"{where}: {text}" if where else text
        return self.scrub(str(error))[:300]

    # --- writes ---
    def create(self, body: dict) -> None:
        self._send("POST", "/api/profiles", body)

    def update(self, name: str, body: dict) -> None:
        self._send("PUT", f"/api/profiles/{quote(name, safe='')}", body)

    def delete(self, name: str) -> None:
        self._send("DELETE", f"/api/profiles/{quote(name, safe='')}")
