"""A strict in-process fake of the Shelley API, as sudo described it (docs/research/shelley-profiles-from-sudo.md).

Strict means: anything outside the contract (host, header, route, method, query, body field, type, template)
is a violation that fails the test. Reachable two ways: as an httpx handler for
`https://<vm>.shelley.exe.xyz` (bearer token required) and as the unix-socket `curl` behind ssh.
"""

from __future__ import annotations

import base64
import copy
import json
import re
import shlex
import subprocess
import time
from urllib.parse import parse_qs, unquote, urlsplit

import httpx
import pytest

TOKEN = "exe0.SENTINEL-TOKEN-do-not-print-0123456789"
VM = "zz-test-vm"
SOCKET = "~/.config/shelley/shelley.sock"

READ_ONLY = ("builtin", "default", "user_edited", "project")
ZERO = {
    "name": "",
    "model": "",
    "thinking_level": "",
    "tool_overrides": {},
    "tools_default_off": False,
    "enabled_executable_tools": [],
    "system_prompt": "",
    "compact_nudge_tokens": 0,
    "idle_compaction_minutes": 0,
    "idle_compaction_prompt": "",
    "cache_keep_warm_minutes": 0,
    "disable_notifications": False,
    "voice_prompt": "",
}
STR = {"name", "model", "thinking_level", "system_prompt", "idle_compaction_prompt", "voice_prompt"}
INT = {"compact_nudge_tokens", "idle_compaction_minutes", "cache_keep_warm_minutes"}
BOOL = {"tools_default_off", "disable_notifications"}
THINKING = {"", "off", "minimal", "low", "medium", "high", "xhigh", "max"}
VARIABLE_ROOTS = {
    "WorkingDirectory", "InitialWorkingDirectory", "UserEmail", "GitInfo", "IsExeDev", "Hostname",
    "DefaultPort", "SudoAskURL", "IsSudoAvailable", "Codebase", "SkillsXML", "Skills", "MCPServersXML",
    "MCPServers", "ExeDevIntegrationsXML", "ExeDevIntegrations", "Integrations",
}  # fmt: skip
TOOLS = ["bash", "read_code", "patch", "change_dir", "subagent", "web_search", "browser", "message_user"]
DEFAULT_TEMPLATE = (
    "You are Shelley, a coding agent. Communicate with brevity.\n\n"
    "{{if .InitialWorkingDirectory}}\nInitial pwd: {{.InitialWorkingDirectory}}\n{{end}}\n"
    "{{if .GitInfo}}\nGit root: {{.GitInfo.Root}}\n{{else}}Not in a git repository.\n{{end}}\n"
    "{{if .Codebase}}{{range .Codebase.InjectFiles}}<root_guidance file=\"{{.}}\">\n"
    "{{index $.Codebase.InjectFileContents .}}\n</root_guidance>\n{{end}}{{end}}\n"
    "Prefer fewer, richer tool calls.\n\n"
)  # fmt: skip


def template_error(src: str) -> tuple[int, int, str] | None:
    """What Shelley's save-time check says about a Go template: (line, column, message) or None."""
    pos, stack = 0, []
    while (start := src.find("{{", pos)) >= 0:
        line = src.count("\n", 0, start) + 1
        col = start - (src.rfind("\n", 0, start) + 1) + 1
        end = src.find("}}", start + 2)
        if end < 0:
            return line, col, "unclosed action"
        pos = end + 2
        body = re.sub(r"^-\s", "", src[start + 2 : end].strip())
        body = re.sub(r"\s-$", "", body).strip()
        if body.startswith("/*"):
            if not body.endswith("*/"):
                return line, col, "unclosed comment"
            continue
        words = re.findall(r'"(?:[^"\\]|\\.)*"|\S+', body)
        head = words[0] if words else ""
        if head in ("if", "with", "range"):
            stack.append(head)
        elif head == "else":
            if not stack:
                return line, col, "unexpected {{else}}"
        elif head == "end":
            if not stack:
                return line, col, "unexpected {{end}}"
            stack.pop()
        elif head in ("template", "define", "block"):
            return line, col, 'template "default" not defined'
        for word in words:
            ref = word[2:] if word.startswith("$.") else word if word.startswith(".") else None
            if ref is not None and ref.lstrip(".") and ref.lstrip(".").split(".")[0] not in VARIABLE_ROOTS:
                return line, col, f"unknown variable .{ref.lstrip('.').split('.')[0]}"
    return (src.count("\n") + 1, 1, "unexpected EOF") if stack else None


def profile_record(**fields) -> dict:
    record = {
        **copy.deepcopy(ZERO),
        "builtin": False,
        "default": False,
        "user_edited": False,
        "project": False,
    }
    record.update(fields)
    return record


class FakeShelley:
    def __init__(self, vms=(VM,)):
        self.vms = set(vms)
        self.tokens = {vm: TOKEN for vm in vms}
        self.accept_signed = True
        self.now = time.time
        self.signed_seen: list = []
        self.profiles: dict[str, dict] = {}
        self.add(
            profile_record(
                name="Default",
                builtin=True,
                default=True,
                cache_keep_warm_minutes=20,
                compact_nudge_tokens=130000,
                idle_compaction_minutes=8,
                idle_compaction_prompt="Think of this as defragmenting: keep what you would regret losing.",
                disable_notifications=True,
                system_prompt="the Default's own prompt is never copied",
            )
        )
        self.add(profile_record(name="Assistant", builtin=True, cache_keep_warm_minutes=8))
        self.default_template = DEFAULT_TEMPLATE
        self.version = {
            "version": "0.2284.940706774",
            "tag": "v0.2284.940706774",
            "commit": "838dfc400ddda1e832df9c94a0483f5b1f10c9b0",
            "commit_time": "2026-12-21T21:11:21Z",
            "capabilities": [],
        }
        self.tools = list(TOOLS)
        self.requests: list[tuple[str, str]] = []  # (via, "METHOD path") for every served request
        self.headers_seen: list[dict] = []
        self.violations: list[str] = []
        self.before: list = []  # callables(method, path, fake) run before a request is served
        self.faults: list = []  # callables(method, path) -> httpx.Response | None; may raise
        self.checks: list[str] = []  # templates sent to /api/system-prompt/check, in order
        self.log: list[tuple[str, str, dict | None]] = []  # (method, path, parsed body) of every request

    def add(self, record: dict) -> dict:
        self.profiles[record["name"]] = record
        return record

    # ---- what a person does in the Shelley UI ----
    def ui_edit(self, name, **fields):
        self.profiles[name].update(fields, user_edited=True)

    def ui_rename(self, old, new):
        """The UI cannot rename in place: it is a new profile (POST) plus a delete."""
        record = self.profiles.pop(old)
        record["name"] = new
        self.profiles[new] = record

    @property
    def writes(self) -> list[tuple[str, str]]:
        return [r for r in self.requests if not r[1].startswith("GET ") and "/check" not in r[1]]

    def fail(self, why: str, what: str):
        message = f"{why}: {what}"
        self.violations.append(message)
        pytest.fail(message)

    # ---- transport 1: https through the proxy ----
    def __call__(self, request: httpx.Request) -> httpx.Response:
        url = request.url
        what = f"{request.method} {url}"
        host = url.host
        vm = host.removesuffix(".shelley.exe.xyz")
        if url.scheme != "https" or vm not in self.vms or host != f"{vm}.shelley.exe.xyz":
            self.fail("wrong server", what)
        bearer = request.headers.get("X-Exedev-Authorization", "")
        if not self.auth_ok(vm, bearer):
            self.fail("bad auth", what)
        if request.headers.get("X-Shelley-Request") != "1":
            self.fail("missing X-Shelley-Request: 1", what)
        self.headers_seen.append(dict(request.headers))
        path = url.raw_path.decode()
        return self.serve("https", request.method, path, request.content, request.headers.get("Content-Type"))

    def auth_ok(self, vm: str, bearer: str) -> bool:
        if bearer == f"Bearer {self.tokens.get(vm, TOKEN)}":
            return True
        if not bearer.startswith("Bearer exe0.") or not self.accept_signed:
            return False
        try:
            _, perms, sig = bearer.removeprefix("Bearer ").split(".")
            raw = json.loads(base64.urlsafe_b64decode(perms + "=" * (-len(perms) % 4)))
        except (ValueError, json.JSONDecodeError):
            return False
        self.signed_seen.append((vm, raw))
        return (
            bool(sig) and set(raw) == {"exp", "ports"} and raw["ports"] == [9999] and raw["exp"] > self.now()
        )

    # ---- transport 2: ssh <vm>.exe.xyz curl --unix-socket ... ----
    def ssh(self, argv: list[str], input: bytes | None):
        if argv[:5] != ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"] or len(argv) != 7:
            self.fail("bad ssh argv", str(argv))
        host, remote = argv[5], argv[6]
        if host.removesuffix(".exe.xyz") not in self.vms or not host.endswith(".exe.xyz"):
            self.fail("wrong ssh host", host)
        words = shlex.split(remote)  # the remote shell leaves `~` for the VM user's home
        if words[0] != "curl" or words[words.index("--unix-socket") + 1] != SOCKET:
            self.fail("not curl on the shelley socket", remote)
        method = words[words.index("-X") + 1]
        url = words[-1]
        headers = {}
        for i, w in enumerate(words):
            if w == "-H":
                key, _, value = words[i + 1].partition(": ")
                headers[key] = value
        if headers.get("X-Shelley-Request") != "1":
            self.fail("missing X-Shelley-Request: 1", remote)
        if not url.startswith(("http://localhost/api/", "http://localhost/version")):
            self.fail("bad url", url)
        if ("--data-binary" in words) != (input is not None):
            self.fail("body and --data-binary disagree", remote)
        self.headers_seen.append(headers)
        response = self.serve(
            "ssh", method, url.removeprefix("http://localhost"), input or b"", headers.get("Content-Type")
        )
        return subprocess.CompletedProcess(
            argv, 0, response.content + b"\n" + str(response.status_code).encode(), b""
        )

    # ---- the API ----
    def serve(self, via, method, raw_path, content, content_type) -> httpx.Response:
        self.requests.append((via, f"{method} {raw_path}"))
        for hook in list(self.before):
            hook(method, raw_path, self)
        for fault in list(self.faults):
            if (response := fault(method, raw_path)) is not None:
                return response
        parts = urlsplit(raw_path)
        path, query = parts.path, parse_qs(parts.query, keep_blank_values=True)
        what = f"{method} {raw_path}"
        body = None
        if method in ("POST", "PUT"):
            if content_type != "application/json":
                self.fail("body without Content-Type: application/json", what)
            try:
                body = json.loads(content)
            except ValueError:
                self.fail("body is not JSON", what)
        elif content:
            self.fail("unexpected body", what)
        self.log.append((method, raw_path, body))
        if path == "/api/profiles" and method == "GET" and not query:
            return httpx.Response(200, json=list(copy.deepcopy(self.profiles).values()))
        if path == "/api/profiles" and method == "POST" and not query:
            return self.save(body, None)
        match = re.fullmatch(r"/api/profiles/([A-Za-z0-9._%-]+)", path)
        if match and not query and method in ("PUT", "DELETE"):
            name = unquote(match[1])
            if method == "PUT":
                return self.save(body, name)
            return self.delete(name)
        if path == "/version" and method == "GET" and not query:
            return httpx.Response(200, json=self.version)
        if path == "/api/tools" and method == "GET" and not query:
            return httpx.Response(
                200,
                json={"tools": [{"name": t, "summary": f"{t} tool", "default_on": True} for t in self.tools]},
            )
        if path == "/api/system-prompt" and method == "GET" and not query:
            return httpx.Response(200, json={"template": self.default_template, "variables": []})
        if path == "/api/system-prompt/check" and method == "POST" and not query:
            if (
                not isinstance(body, dict)
                or set(body) != {"template"}
                or not isinstance(body["template"], str)
            ):
                self.fail("bad check body", what)
            self.checks.append(body["template"])
            found = template_error(body["template"])
            error = None if found is None else {"line": found[0], "column": found[1], "message": found[2]}
            return httpx.Response(200, json={"error": error})
        self.fail("unknown route", what)

    def error(self, status, message):
        return httpx.Response(status, json={"error": message})

    def validate(self, body, what) -> str | None:
        if not isinstance(body, dict):
            self.fail("profile body is not an object", what)
        for key in body:
            if key in READ_ONLY:
                return f"{key} can't be changed by saving settings"
            if key not in ZERO:
                return f'json: unknown field "{key}"'
        for key, value in body.items():
            ok = (
                isinstance(value, str) if key in STR
                else type(value) is int if key in INT
                else type(value) is bool if key in BOOL
                else isinstance(value, list) and all(isinstance(v, str) for v in value) if key == "enabled_executable_tools"
                else isinstance(value, dict) and all(isinstance(v, str) for v in value.values())
            )  # fmt: skip
            if not ok:
                return f"json: cannot unmarshal into field {key}"
        if body.get("thinking_level", "") not in THINKING:
            return "invalid thinking_level"
        for tool, setting in body.get("tool_overrides", {}).items():
            if setting not in ("on", "off"):
                return f'tool_overrides[{tool}] must be "on" or "off"'
        if found := template_error(body.get("system_prompt", "")):
            return f"line {found[0]}: {found[2]}"
        return None

    def save(self, body, path_name) -> httpx.Response:
        what = f"save {path_name or ''}"
        if (problem := self.validate(body, what)) is not None:
            return self.error(400, problem)
        name = body.get("name", "")
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}", name):
            return self.error(400, "invalid name")
        if path_name is None:
            if name in self.profiles:
                return self.error(409, "already exists")
            self.profiles[name] = profile_record(**body)
            return httpx.Response(201, json=self.profiles[name])
        if path_name not in self.profiles:
            return self.error(404, "not found")
        if name != path_name:
            return self.error(400, "name can't be changed by saving settings")
        old = self.profiles[path_name]
        # PUT is a full replace: omitted fields reset to zero.
        self.profiles[name] = profile_record(
            **{**body, "builtin": old["builtin"], "default": old["default"], "project": old["project"]},
            user_edited=True,
        )
        return httpx.Response(200, json=self.profiles[name])

    def delete(self, name) -> httpx.Response:
        record = self.profiles.get(name)
        if record is None:
            return self.error(404, "not found")
        if record["default"]:
            return self.error(409, "the default profile can't be deleted")
        del self.profiles[name]
        return httpx.Response(204)
