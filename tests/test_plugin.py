"""The plugin through prj: registration, status, the machine-scope token action, configuration errors."""

import json

import pytest

import prunejuice_shelley
from fake import TOKEN, VM
from prunejuice_shelley import core

MINT = [
    "ssh",
    "exe.dev",
    "ssh-key",
    "generate-api-key",
    "--label=prj",
    f"--vm={VM}",
    "--ports=9999",
    "--exp=30d",
    "--json",
]


def token(env, *args):
    return env.prj("token", VM, *args)


def test_about_and_hooks():
    about = prunejuice_shelley.plugin_about()
    assert about.url.startswith("https://") and about.reads and about.writes
    assert prunejuice_shelley.PRUNEJUICE_API == 1


# --- token (machine scope) -------------------------------------------------------------------------------------


def test_token_plan_prints_the_command_and_runs_nothing(env):
    code, out, err = token(env)
    assert code == 0 and env.proc_calls == [] and env.fake.requests == []
    assert (
        "ssh exe.dev ssh-key generate-api-key --label=prj --vm=zz-test-vm --ports=9999 --exp=30d --json"
        in out
    )
    assert "keychain:prj-shelley/zz-test-vm" in out and "nothing was run" in out


def test_token_write_mints_into_the_keychain_and_prints_no_token(env):
    env.keychain.clear()
    code, out, err = token(env, "--write")
    assert code == 0 and env.proc_calls == [MINT, ["security", "-i"]]
    assert env.keychain[VM] == TOKEN and TOKEN not in out + err
    assert "keychain:prj-shelley/zz-test-vm" in out and "revoke" in out
    assert env.run("--write")[0] == 0, "the stored token is the one the plugin then uses"


def test_token_write_json(env):
    code, out, _ = token(env, "--write", "--json")
    data = json.loads(out)
    assert code == 0 and data == {
        "vm": VM, "mode": "keychain", "ref": "keychain:prj-shelley/zz-test-vm",
        "command": " ".join(MINT), "written": True,
    }  # fmt: skip


def test_the_token_goes_to_security_on_stdin_never_on_a_command_line(env):
    token(env, "--write")
    assert all(TOKEN not in " ".join(argv) for argv in env.proc_calls)


@pytest.mark.parametrize(
    "output",
    [
        json.dumps({"token": TOKEN}),
        json.dumps({"api_key": TOKEN}),
        json.dumps({"label": "prj", "ports": [9999], "token": TOKEN, "exp": "30d"}),
    ],
)
def test_a_token_is_read_from_the_json_under_token_or_api_key(env, output):
    env.mint_output = output
    code, out, err = token(env, "--write")
    assert code == 0 and env.keychain[VM] == TOKEN and TOKEN not in out + err


@pytest.mark.parametrize(
    "output",
    [
        TOKEN + "\n",  # a bare token is no longer accepted: --json is asked for
        f"Generated API key\n{TOKEN}\n",
        json.dumps({"key": TOKEN}),  # neither token nor api_key
        json.dumps({"token": 123}),
        json.dumps({"token": ""}),
        json.dumps([TOKEN]),
        "",
    ],
)
def test_any_other_mint_output_is_refused_and_stores_nothing(env, output):
    env.keychain.clear()
    env.mint_output = output
    code, out, err = token(env, "--write")
    assert code == 3 and VM not in env.keychain and "`token` or `api_key`" in out + err
    assert TOKEN not in out + err


def test_the_mint_asks_for_json_and_a_30_day_expiry(env):
    token(env, "--write")
    (argv,) = [a for a in env.proc_calls if a[:3] == ["ssh", "exe.dev", "ssh-key"]]
    assert "--json" in argv and "--exp=30d" in argv and "--ports=9999" in argv and "--label=prj" in argv


def test_a_failed_mint_does_not_leak_what_it_printed(env, monkeypatch):
    env.keychain.clear()
    import subprocess

    real = env.run_proc
    monkeypatch.setattr(
        "prunejuice_shelley.proc.RUN",
        lambda argv, **kw: (
            subprocess.CompletedProcess(argv, 1, f"error: {TOKEN}".encode(), b"")
            if argv[:2] == ["ssh", "exe.dev"]
            else real(argv, **kw)
        ),
    )
    code, out, err = token(env, "--write")
    assert code == 3 and VM not in env.keychain and TOKEN not in out + err


def test_a_keychain_refusal_is_a_failure(env, monkeypatch):
    import subprocess

    real = env.run_proc
    monkeypatch.setattr(
        "prunejuice_shelley.proc.RUN",
        lambda argv, **kw: (
            subprocess.CompletedProcess(argv, 1, b"", b"denied")
            if argv == ["security", "-i"]
            else real(argv, **kw)
        ),
    )
    assert token(env, "--write")[0] == 3


def test_token_refuses_a_bad_vm_name(env):
    code, out, err = env.prj("token", "Bad_VM")
    assert code == 2 and env.proc_calls == []


def test_token_is_a_team_action_that_needs_a_team(env):
    code, out, err = env.prj("token", VM, scope=())
    assert code != 0 and env.proc_calls == []


# --- configuration ---------------------------------------------------------------------------------------------


def test_a_team_without_shelley_vms_is_refused(env):
    env.vms = None
    code, text = env.run()
    assert code == 2 and "shelley.vms" in text and env.fake.requests == []


def test_vm_flag_must_be_one_of_the_teams_vms(env):
    code, text = env.run("--vm", "zz-other-vm")
    assert code == 2 and env.fake.requests == []


def test_several_vms_are_planned_independently_and_vm_selects_one(env):
    second, secret = "zz-second-vm", "exe0.SECOND-token-0123456789-abc"
    env.vms = [VM, second]
    env.fake.vms.add(second)
    env.fake.tokens[second], env.keychain[second] = secret, secret
    code, acts = env.actions()
    assert code == 1 and acts == {(VM, "reviewer"): ("create", ""), (second, "reviewer"): ("create", "")}
    code, acts = env.actions("--vm", second)
    assert acts == {(second, "reviewer"): ("create", "")}


def test_an_old_prunejuice_without_the_profile_api_says_to_upgrade(env, monkeypatch):
    monkeypatch.setattr(core, "USING_CORE", False)
    code, out, err = env.prj("profiles")
    assert code != 0 and "profile API" in out + err and env.fake.requests == []


def test_profiles_published_for_no_profile_say_so(env):
    [env.remove(n) for n in list(env.names)]
    code, text = env.run()
    assert code == 0 and "nothing to publish" in text


# --- status ----------------------------------------------------------------------------------------------------


def test_status_offline_reads_no_vm_and_no_token(env):
    env.run("--write")
    env.proc_calls.clear()
    before = len(env.fake.requests)
    code, text = env.run("--offline", action="status")
    assert code == 0 and len(env.fake.requests) == before and env.proc_calls == []
    assert "recorded" in text and "reviewer" in text and "keychain:prj-shelley/zz-test-vm" in text


def test_status_states(env):
    env.add("other")
    env.run("--write")
    code, data = env.json(action="status")
    assert code == 0 and {p["state"] for p in data["vms"][0]["profiles"]} == {"ok"}
    env.fake.ui_edit("reviewer", thinking_level="low")
    del env.fake.profiles["other"]
    code, data = env.json(action="status")
    states = {p["profile"]: p["state"] for p in data["vms"][0]["profiles"]}
    assert code == 1 and states == {"reviewer": "modified", "other": "missing"}


def test_status_makes_reads_only(env):
    env.run("--write")
    writes = len(env.fake.writes)
    env.run(action="status")
    assert len(env.fake.writes) == writes and {r.split()[0] for _, r in env.fake.requests[-2:]} == {"GET"}


def test_status_reports_an_unreachable_vm_as_a_failure(env):
    env.keychain.clear()
    code, data = env.json(action="status")
    assert code == 3 and data["vms"][0]["error"]


def test_status_without_a_vm_is_refused(env):
    env.vms = []
    code, out, err = env.prj("status", "--json")
    assert code == 2 and "shelley.vms" in out + err and env.fake.requests == []
