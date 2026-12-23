import json
import socket
import subprocess

import httpx
import pytest

import prunejuice_shelley
from fake import TOKEN, VM, FakeShelley
from prunejuice.cli import main
from prunejuice.testing.plugins import FakeEP, install
from prunejuice_shelley import commands, proc, shell

KEYCHAIN_ARGV = ["security", "find-generic-password", "-s", "prj-shelley", "-a", VM, "-w"]
# The body has `+`, `/` and `=` so the b64url mapping is visible in the token.
SIG_LINES = ["U1NIU0lHAAAAAQAAADMAAAALc3NoLWVk+/MjU1MTkAAAAg", "SENTINELSIGNATUREBODY+/abc==", "ZZ+/9=="]
SIGNATURE_ARMOR = "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(SIG_LINES) + "\n-----END SSH SIGNATURE-----\n"
KEY = "/tmp/zz-prj-shelley.pub"
INSTRUCTIONS = "Review the change.\nReport findings; never edit.\nUse {{braces}} literally."
SHELL = {"model": "", "thinking_level": "high", "tool_overrides": {"bash": "on", "browser": "off"}}


@pytest.fixture(autouse=True)
def no_network(monkeypatch, request):
    """Gate 4: nothing in the suite reaches a network, a process or a real transport."""

    def refuse(*args, **kwargs):
        raise AssertionError("the suite must never touch the network or start a process")

    monkeypatch.setattr(socket.socket, "connect", refuse)
    monkeypatch.setattr(socket, "getaddrinfo", refuse)
    monkeypatch.setattr(subprocess, "run", refuse)
    monkeypatch.setattr(subprocess, "Popen", refuse)
    monkeypatch.setattr(httpx.HTTPTransport, "handle_request", refuse)
    # `proc.RUN` is replaced by the env fixture; until then it is the refusing seam above.
    real_init = httpx.Client.__init__
    constructed = []

    def spy(self, *args, **kwargs):
        constructed.append(kwargs.get("transport"))
        real_init(self, *args, **kwargs)

    monkeypatch.setattr(httpx.Client, "__init__", spy)
    yield constructed
    if not request.node.get_closest_marker("unmocked_client"):
        assert all(isinstance(t, httpx.MockTransport) for t in constructed), (
            "an httpx client had no mock transport"
        )


class Env:
    """A team `acme` with real core profiles: the library, a team entry per profile, the parts and shells on disk."""

    def __init__(self, tmp_path, capsys, monkeypatch):
        self.tmp, self.capsys = tmp_path, capsys
        self.catalog = tmp_path / "catalog.toml"
        self.pdir = tmp_path / "profiles"
        monkeypatch.setenv("PRJ_PROFILES_DIR", str(self.pdir))
        self.fake = FakeShelley()
        self.vms = [VM]
        self.properties = {"site.label": "acme-label"}
        self.names: list[str] = []
        self.project_props: dict | None = None  # properties of project `pa` of team acme
        self.keychain: dict[str, str] = {VM: TOKEN}
        self.minted: list[str] = []
        self.proc_calls: list[list[str]] = []
        self.sleeps: list[float] = []
        self.signed: list = []
        self.sign_fails = False
        self.mint_output = json.dumps({"token": TOKEN})
        self.add("reviewer")

    def put(self, rel, data):
        path = self.pdir / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data if isinstance(data, bytes) else data.encode())

    def add(self, name, shell_obj=None, instructions=INSTRUCTIONS, raw=None):
        """A library profile `name` (one part, one shell) that the team uses and publishes to Shelley."""
        body = raw if raw is not None else json.dumps(SHELL if shell_obj is None else shell_obj).encode()
        self.put(f"roles/{name}.md", instructions.rstrip("\n") + "\n")
        self.put(f"shells/{name}.shelley.json", body)
        if name not in self.names:
            self.names.append(name)

    def remove(self, name):
        """Take a profile out of the catalog (its files stay)."""
        self.names.remove(name)

    def rendered(self, instructions=INSTRUCTIONS):
        """What core renders for a single-part profile."""
        return instructions.rstrip("\n") + "\n"

    def write_catalog(self):
        props = "".join(f"{json.dumps(k)} = {json.dumps(v)}\n" for k, v in self.properties.items())
        vms = f"shelley.vms = {json.dumps(self.vms)}\n" if self.vms is not None else ""
        library = "".join(
            f'[profiles.{n}]\ndescription = "{n} description"\ninstructions = ["roles/{n}.md"]\n'
            f'native = {{ shelley-profile = "shells/{n}.shelley.json" }}\n'
            for n in self.names
        )
        team = "".join(
            f'[teams.acme.profiles.{n}]\nbase = "{n}"\ntargets = ["shelley-profile"]\n' for n in self.names
        )
        project = ""
        if self.project_props is not None:
            pp = "".join(f"{json.dumps(k)} = {json.dumps(v)}\n" for k, v in self.project_props.items())
            project = (
                f'[projects.pa]\nteam = "acme"\nname = "PA"\nrepo = "{self.tmp}/repo-pa"\nkind = "worktree"\n'
                f'ownership = "own"\n[projects.pa.properties]\n{pp}'
            )
        self.catalog.write_text(
            f'schema_version = 1\n[teams.acme]\nname = "Acme"\nhomes = ["{self.tmp}/home-acme"]\n'
            f'plugins = ["shelley"]\n[teams.acme.properties]\n{vms}{props}{library}{team}{project}'
        )

    def run_proc(self, argv, *, input=None, timeout=30.0):
        self.proc_calls.append(argv)
        assert timeout <= 60
        if argv[:5] == KEYCHAIN_ARGV[:5] and argv[6:] == ["-w"]:
            token = self.keychain.get(argv[5])
            if token is None:
                return subprocess.CompletedProcess(argv, 44, b"", b"not found")
            return subprocess.CompletedProcess(argv, 0, token.encode() + b"\n", b"")
        if argv == ["security", "-i"]:
            words = input.decode().split()
            assert words[:5] == ["add-generic-password", "-U", "-s", "prj-shelley", "-a"] and words[6] == "-w"
            self.keychain[words[5]] = words[7]
            return subprocess.CompletedProcess(argv, 0, b"", b"")
        if argv[:3] == ["ssh", "exe.dev", "ssh-key"]:
            assert argv[3:] == [
                "generate-api-key",
                "--label=prj",
                f"--vm={VM}",
                "--ports=9999",
                "--exp=30d",
                "--json",
            ]
            self.minted.append(VM)
            return subprocess.CompletedProcess(argv, 0, self.mint_output.encode(), b"")
        if argv[:4] == ["ssh-keygen", "-Y", "sign", "-f"]:
            self.signed.append((argv, input))
            if self.sign_fails:
                return subprocess.CompletedProcess(argv, 255, b"", b"Couldn't load key")
            return subprocess.CompletedProcess(
                argv,
                0,
                SIGNATURE_ARMOR.encode(),
                b"Signing data on standard input\nSigning file via ssh-agent\n",
            )
        if argv[0] == "ssh":
            return self.fake.ssh(argv, input)
        pytest.fail(f"unexpected process: {argv}")

    def prj(self, action, *args, scope=("--team", "acme")):
        """`prj shelley <action>` end to end through prunejuice's plugin machinery."""
        self.write_catalog()
        self.capsys.readouterr()
        code = main(["--catalog", str(self.catalog), "shelley", action, *scope, *args])
        out, err = self.capsys.readouterr()
        text = out + err
        assert TOKEN not in text, "the token reached the output"
        assert not self.fake.violations, self.fake.violations
        return code, out, err

    def run(self, *args, action="profiles"):
        code, out, err = self.prj(action, *args)
        return code, out + err

    def json(self, *args, action="profiles"):
        code, out, err = self.prj(action, "--json", *args)
        return code, json.loads(out)

    def actions(self, *args):
        code, data = self.json(*args)
        return code, {
            (v["vm"], i["profile"]): (i["action"], i.get("reason", ""))
            for v in data["vms"]
            for i in v["items"]
        }

    def one(self, *args, profile="reviewer"):
        code, data = self.json(*args)
        item = next(i for v in data["vms"] for i in v["items"] if i["profile"] == profile)
        return code, item

    @property
    def live(self):
        return self.fake.profiles["reviewer"]

    def ledger_files(self):
        from prunejuice import paths

        return (
            sorted((paths.state_dir() / "receipts").rglob("*.json"))
            if (paths.state_dir() / "receipts").exists()
            else []
        )


@pytest.fixture
def env(tmp_path, capsys, monkeypatch):
    tmp_path = tmp_path.resolve()
    monkeypatch.setenv("HOME", str(tmp_path / "home"))
    monkeypatch.setenv("PRJ_STATE_DIR", str(tmp_path / "state"))
    install(monkeypatch, FakeEP("shelley", prunejuice_shelley))
    instance = Env(tmp_path, capsys, monkeypatch)
    monkeypatch.setattr(proc, "RUN", instance.run_proc)
    monkeypatch.setattr(commands, "TRANSPORT", httpx.MockTransport(instance.fake))
    monkeypatch.setattr(commands, "SLEEP", instance.sleeps.append)
    yield instance
    assert not instance.fake.violations, instance.fake.violations


def composed(env_, default=None, name="reviewer", instructions=None, src=None):
    """The system prompt the plugin must save, built independently of the plugin's compose()."""
    default = env_.fake.default_template if default is None else default
    instructions = env_.rendered(INSTRUCTIONS if instructions is None else instructions)
    live_src = (
        shell.MARKER_RE.search(env_.fake.profiles[name]["system_prompt"])["src"]
        if src is None and name in env_.fake.profiles
        else src
    )
    base = shell.sha256(default)
    v = env_.fake.version
    marker = (
        f"{{{{- /* prj:managed team=acme profile={name} base={base} tag={v['tag']} commit={v['commit'][:7]} "
        f"src={live_src} */ -}}}}"
    )
    return marker + default.rstrip("\n") + "\n\n" + instructions.replace("{{", '{{"{{"}}')
