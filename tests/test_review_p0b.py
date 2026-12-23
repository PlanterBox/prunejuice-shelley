"""Second review: token mode from the effective config, scan before any request, transmission record, deps."""

import functools
import json
import re

import pytest

from conftest import KEY
from fake import VM
from prunejuice_shelley import api, core

SECRET = "ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"


# --- 1. token --write follows the EFFECTIVE mode ----------------------------------------------------------------


@pytest.mark.parametrize("flags", [["--write"], ["--write", "--json"]])
def test_token_write_with_a_team_signing_key_never_mints_or_stores(env, flags):
    env.properties["shelley.signing-key"] = KEY
    code, out, err = env.prj("token", VM, *flags)
    assert code == 0 and env.minted == [] and env.keychain == {VM: __import__("fake").TOKEN}
    assert env.proc_calls == [], "no ssh (mint), no security (store), nothing"
    assert "signing" in out and ("does nothing" in out or '"written": false' in out)


def test_token_without_any_signing_key_still_mints_on_write(env):
    env.keychain.clear()
    assert env.prj("token", VM, "--write")[0] == 0 and VM in env.keychain and env.minted == [VM]


def test_the_cli_flag_and_the_team_key_agree_on_signing_mode(env):
    env.properties["shelley.signing-key"] = KEY
    code, out, err = env.prj("token", VM, "--signing-key", "/tmp/other.pub", "--write")
    assert code == 0 and env.proc_calls == [] and "/tmp/other.pub" in out


def test_a_project_level_key_does_not_switch_token_to_signing(env):
    env.project_props = {"shelley.signing-key": KEY}
    env.keychain.clear()
    code, out, err = env.prj("token", VM, "--write", scope=("--project", "pa"))
    assert env.minted == [VM], "the key is a team property: a project's is ignored"


# --- 2. the scan comes before any request that carries shell data ----------------------------------------------


class View:
    """A core ProfileView stand-in whose bind yields a secret-shaped value."""

    ok, problem = True, ""
    description = "d"
    instructions = "Plain.\n"
    source_digest = "a" * 64
    variables = {"prop.x": "hidden"}
    deps = "parsed"

    def __init__(self, shell_obj, secret_on_bind=True):
        self.name = "reviewer"
        self.shell = json.dumps(shell_obj).encode()
        self.secret_on_bind = secret_on_bind

    def bind(self, text):
        return text.replace("{prj:prop.x}", SECRET) if self.secret_on_bind else text


def carrying_shell_data(env):
    """Requests that carry data from the shell: every body (dry run, POST, PUT)."""
    return [(m, p) for m, p, body in env.fake.log if body is not None]


def use(env, monkeypatch, view):
    monkeypatch.setattr(core, "profile_set", lambda ctx, fmt=core.FORMAT: (view,))


@pytest.mark.parametrize(
    "shell_obj",
    [
        {"voice_prompt": "{prj:prop.x}"},
        {"name": "{prj:prop.x}"},
        {"system_prompt": "{prj:prop.x}\n{prj:instructions}"},
        {"idle_compaction_prompt": "a {prj:prop.x} b"},
    ],
)
def test_a_secret_shaped_bound_value_reaches_no_request(env, monkeypatch, shell_obj):
    use(env, monkeypatch, View(shell_obj))
    code, out, err = env.prj("profiles", "--write", "--json")
    assert code == 4 and "profile-looks-secret" in out
    assert carrying_shell_data(env) == [], "the dry run must not see it either"
    assert SECRET not in out + err and env.fake.checks == []


def test_a_secret_shaped_key_is_scanned_and_never_echoed(env, monkeypatch):
    use(env, monkeypatch, View({"tool_overrides": {SECRET: "on"}}, secret_on_bind=False))
    code, out, err = env.prj("profiles", "--write")
    assert code == 4 and SECRET not in out + err and carrying_shell_data(env) == []
    assert "profile-looks-secret" in out


def test_an_unknown_field_named_like_a_secret_is_refused_without_echoing_it(env, monkeypatch):
    use(env, monkeypatch, View({SECRET: 1}, secret_on_bind=False))
    code, out, err = env.prj("profiles", "--json")
    assert SECRET not in out + err and carrying_shell_data(env) == []


def test_a_secret_in_the_shelleys_own_default_is_refused_before_the_dry_run(env):
    env.fake.default_template = "Default text with " + SECRET + "\n"
    code, out, err = env.prj("profiles", "--write", "--json")
    assert code == 4 and SECRET not in out + err and carrying_shell_data(env) == []


def test_a_clean_profile_still_reaches_the_dry_run_and_the_save(env, monkeypatch):
    use(env, monkeypatch, View({"voice_prompt": "{prj:prop.x}"}, secret_on_bind=False))
    assert env.prj("profiles", "--write")[0] == 0 and env.fake.checks and env.fake.writes


# --- 3. the plan records what the dry run was sent, even when it is refused --------------------------------------


def test_a_refused_dry_run_still_states_what_was_sent(env):
    env.fake.default_template = "first\n  {{.NoSuchVar}}\n"
    code, data = env.json()
    (vm,) = data["vms"]
    (item,) = vm["items"]
    sent = [body for m, p, body in env.fake.log if p == "/api/system-prompt/check"]
    assert item["action"] == "invalid" and item["dry_run"] is True
    assert (
        item["check_bytes"]
        == len(api.encode(sent[0]))
        == len(json.dumps(sent[0], ensure_ascii=False).encode())
    )
    assert item["check_bytes"] > len(sent[0]["template"].encode()), "the request, not the template text"
    assert vm["target"] == "https://zz-test-vm.shelley.exe.xyz" and item.get("variables", []) == []
    text = env.run()[1]
    assert "leaves this machine: to https://zz-test-vm.shelley.exe.xyz; remote dry run" in text


def test_the_dry_run_bytes_are_the_serialized_request_for_an_accepted_prompt_too(env):
    code, item = env.one()
    sent = next(body for m, p, body in env.fake.log if p == "/api/system-prompt/check")
    assert item["check_bytes"] == len(json.dumps(sent, ensure_ascii=False).encode())


def test_a_profile_refused_by_the_scan_says_nothing_was_sent(env, monkeypatch):
    use(env, monkeypatch, View({"voice_prompt": "{prj:prop.x}"}))
    code, data = env.json("--write")
    (item,) = data["vms"][0]["items"]
    assert item["action"] == "invalid" and "check_bytes" not in item and "dry_run" not in item
    assert "nothing was sent" in item["reason"] + item.get("detail", "")


# --- 4. ledger deps and the local rename rule --------------------------------------------------------------------


def test_ownership_is_recorded_with_the_views_deps_which_is_parsed_for_this_format(env, monkeypatch):
    calls = []
    real = core.ledger.record

    @functools.wraps(real)  # keeps the real signature, which core.require() inspects
    def spy(ctx, **kw):
        calls.append(dict(kw))
        return real(ctx, **kw)

    monkeypatch.setattr(core.ledger, "record", spy)
    assert env.run("--write")[0] == 0
    assert calls and all(c.get("deps") == "parsed" for c in calls)
    (path,) = env.ledger_files()
    assert json.loads(path.read_text())["deps"] == "parsed"


def test_the_local_rename_check_stands_even_if_core_stops_refusing(env, monkeypatch):
    env.run("--write")
    env.fake.ui_rename("reviewer", "reviewer-renamed")
    real = core.decide

    def lax(desired, entry, observed_hash, **flags):
        return real(desired, None, None, **{k: v for k, v in flags.items() if k in ("adopt", "force")})

    monkeypatch.setattr(core, "decide", lax)  # a core that answers `create` for a renamed profile
    code, item = env.one("--write", "--force")
    assert (item["action"], item["reason"]) == ("REFUSE", "renamed-target")
    assert set(env.fake.profiles) == {"Default", "Assistant", "reviewer-renamed"}
    assert re.fullmatch(r"[0-9a-f]{64}", "a" * 64)
