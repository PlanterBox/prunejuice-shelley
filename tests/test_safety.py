"""Gate 3 (the token never leaks), gate 4 (no network), and what must never leave the machine."""

import json
import subprocess

import httpx
import pytest

from conftest import SHELL
from fake import TOKEN, VM
from prunejuice import invariants, paths
from prunejuice.errors import PrjError
from prunejuice_shelley import api, output, secrets

LEAKY = TOKEN  # the sentinel, spelled once


def everything_on_disk():
    root = paths.state_dir()
    return (
        "".join(p.read_text(errors="replace") for p in root.rglob("*") if p.is_file())
        if root.exists()
        else ""
    )


def scenario_plan(env):
    """Nothing goes wrong: a plan."""


def scenario_write(env):
    """Nothing goes wrong: a write."""


def scenario_api_error(env):
    env.fake.faults.append(
        lambda m, p: (
            httpx.Response(403, json={"error": f"invalid bearer {LEAKY}"}) if p == "/api/tools" else None
        )
    )


def scenario_timeout(env):
    def hang(method, path):
        raise httpx.ReadTimeout(f"timed out: {LEAKY}")

    env.fake.faults.append(hang)


def scenario_connect_error(env):
    def refuse(method, path):
        raise httpx.ConnectError(f"cannot connect with {LEAKY}")

    env.fake.faults.append(refuse)


def scenario_crash(env):
    def boom(method, path):
        raise RuntimeError(f"unexpected: {LEAKY}")

    env.fake.faults.append(boom)


def scenario_non_json_with_token(env):
    env.fake.faults.append(
        lambda m, p: httpx.Response(200, text=f"login page for {LEAKY}") if p == "/api/profiles" else None
    )


def scenario_error_on_write(env):
    env.fake.faults.append(
        lambda m, p: (
            httpx.Response(500, json={"error": f"internal {LEAKY}"})
            if m == "POST" and p == "/api/profiles"
            else None
        )
    )


SCENARIOS = [
    (scenario_plan, []),
    (scenario_write, ["--write"]),
    (scenario_api_error, []),
    (scenario_timeout, []),
    (scenario_connect_error, ["--write"]),
    (scenario_crash, []),
    (scenario_non_json_with_token, []),
    (scenario_error_on_write, ["--write"]),
]


@pytest.mark.parametrize(
    ("scenario", "flags"), SCENARIOS, ids=lambda v: getattr(v, "__name__", "") or "+".join(v) or "plain"
)
@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("action", ["profiles", "status"])
def test_the_token_never_reaches_stdout_stderr_json_the_ledger_or_exception_text(
    env, scenario, flags, as_json, action
):
    scenario(env)
    args = [*flags, "--json"] if as_json else list(flags)
    if action == "status":
        args = [a for a in args if a != "--write"]
    code, out, err = env.prj(action, *args)  # asserts the token is absent from out and err
    assert TOKEN not in out + err
    assert TOKEN not in everything_on_disk(), "the token reached the ledger or the state dir"
    if as_json and out.strip():
        json.loads(out)  # still valid JSON after redaction


def test_a_token_echoed_by_the_server_is_replaced_not_dropped(env):
    scenario_api_error(env)
    code, text = env.run()
    assert code == 3 and "[token]" in text and TOKEN not in text


def test_the_sink_scrubs_an_exception_and_drops_its_cause_and_context():
    def run():
        secrets.register(LEAKY)
        raise PrjError(
            "x-code", f"failed with {LEAKY}", hint=f"try {LEAKY}", subject=LEAKY, details=[f"line {LEAKY}"]
        )

    with pytest.raises(PrjError) as caught:
        output.guarded(run)()
    exc = caught.value
    text = " ".join(
        [str(exc), repr(exc), exc.code, exc.message, exc.hint, exc.subject, *exc.details, *exc.lines()]
    )
    assert LEAKY not in text and "[token]" in text
    assert exc.__cause__ is None and exc.__context__ is None


def test_an_unexpected_exception_is_reduced_to_its_type_name():
    def run():
        secrets.register(LEAKY)
        raise ValueError(f"contains {LEAKY}")

    with pytest.raises(PrjError) as caught:
        output.guarded(run)()
    exc = caught.value
    assert exc.message == "shelley: ValueError" and LEAKY not in repr(exc) and exc.__context__ is None


def test_redaction_covers_the_json_escaped_form_and_ignores_short_values():
    tricky = 'exe0.abc"def\\ghi-0123456789'
    redact = output.redactor([tricky, "short"])
    assert redact(f"a {tricky} b {json.dumps(tricky)[1:-1]} c short") == "a [token] b [token] c short"


def test_the_sink_buffers_stdout_and_stderr_and_scrubs_both(capsys):
    def run():
        secrets.register(LEAKY)
        print(f"out {LEAKY}")
        print(f"err {LEAKY}", file=__import__("sys").stderr)
        return 7

    assert output.guarded(run)() == 7
    captured = capsys.readouterr()
    assert captured.out == "out [token]\n" and captured.err == "err [token]\n"


def test_every_token_of_a_run_is_redacted_not_only_the_first(env):
    second_vm, second = "zz-second-vm", "exe0.SECOND-SENTINEL-token-0123456789"
    env.vms = [VM, second_vm]
    env.fake.vms.add(second_vm)
    env.fake.tokens[second_vm] = second
    env.keychain[second_vm] = second
    env.fake.faults.append(
        lambda m, p: (
            httpx.Response(403, json={"error": f"bad {TOKEN} and {second}"}) if p == "/api/tools" else None
        )
    )
    code, out, err = env.prj("profiles")
    assert code == 3 and second not in out + err and TOKEN not in out + err
    assert out.count("[token]") >= 2 and second not in everything_on_disk()


def test_the_ledger_and_state_never_hold_instruction_text_or_a_credential(env):
    env.run("--write")
    disk = everything_on_disk()
    assert "Review the change" not in disk and "Bearer" not in disk and "X-Exedev" not in disk


def test_the_token_is_only_ever_in_the_authorization_header(env):
    env.run("--write")
    for _, path, body in env.fake.log:
        assert TOKEN not in path and TOKEN not in json.dumps(body)


# --- gate 4: no network --------------------------------------------------------------------------------------


@pytest.mark.unmocked_client
def test_a_real_transport_cannot_be_used_in_this_suite():
    transport = api.HttpsTransport(VM, TOKEN)  # no mock: the suite's guard must stop the request
    with pytest.raises(AssertionError, match="never touch the network"):
        transport.request("GET", "/api/profiles", None)


def test_no_process_can_be_started_in_this_suite():
    with pytest.raises(AssertionError, match="never touch the network or start a process"):
        subprocess.run(["true"])


def test_sockets_are_blocked():
    import socket

    with pytest.raises(AssertionError):
        socket.create_connection(("zz-test-vm.shelley.exe.xyz", 443), timeout=1)


def test_the_plugin_only_asks_for_synthetic_hosts_in_the_suite(env):
    seen = []
    handler = env.fake

    def spy(request):
        seen.append(request.url.host)
        return handler(request)

    from prunejuice_shelley import commands

    commands.TRANSPORT = httpx.MockTransport(spy)
    env.run("--write")
    assert set(seen) == {"zz-test-vm.shelley.exe.xyz"}


@pytest.mark.unmocked_client
def test_the_default_client_without_a_seam_would_not_get_a_mock_transport(env, monkeypatch):
    """The seam is the only way a test gets a transport: with it removed the request is blocked, not sent."""
    from prunejuice_shelley import commands

    monkeypatch.setattr(commands, "TRANSPORT", None)
    code, out, err = env.prj("profiles")
    assert code == 1 and "plugin-crashed" in out + err and env.fake.requests == []
    # the autouse guard asserts, at teardown, that every httpx client the suite built had a mock transport;
    # the two `unmocked_client` tests build one without it on purpose, and the socket guard stops them.


# --- what must never be sent -----------------------------------------------------------------------------------


@pytest.mark.parametrize("sample", ["ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5", "AKIAIOSFODNN7EXAMPLE"])
@pytest.mark.parametrize("where", ["instructions", "shell"])
def test_a_secret_shaped_part_or_shell_is_refused_and_nothing_is_sent(env, sample, where):
    assert invariants.secret_shape(sample)
    if where == "instructions":
        env.add("reviewer", instructions=f"Use the key {sample} to log in.")
    else:
        env.add("reviewer", {**SHELL, "voice_prompt": sample})
    code, item = env.one("--write")
    assert (code, item["action"]) == (4, "invalid") and "profile-looks-secret" in item["reason"]
    assert sample not in json.dumps(item) and env.fake.writes == [] and env.fake.checks == []


@pytest.mark.parametrize("text", ["{prj:no.such}", "{prj:prop.not-set}", "{prj:}"])
def test_an_unbindable_placeholder_is_refused_with_its_name_only(env, text):
    env.add("reviewer", {**SHELL, "voice_prompt": text})
    code, item = env.one("--write")
    assert (code, item["action"]) == (4, "invalid") and "profile-" in item["reason"] and env.fake.writes == []


def test_an_optional_placeholder_that_is_missing_renders_empty(env):
    env.add("reviewer", {**SHELL, "voice_prompt": "a{prj:prop.not-set?}b"})
    assert env.run("--write")[0] == 0 and env.live["voice_prompt"] == "ab"


def test_a_bound_value_is_never_scanned_again(env):
    env.properties["site.label"] = "{prj:team.name}"
    env.add("reviewer", {**SHELL, "voice_prompt": "{prj:prop.site.label}"})
    assert env.run("--write")[0] == 0 and env.live["voice_prompt"] == "{prj:team.name}"


def test_abbreviated_flags_are_refused(env):
    with pytest.raises(SystemExit) as exc:
        env.prj("profiles", "--writ")
    assert exc.value.code == 2 and env.fake.requests == []
