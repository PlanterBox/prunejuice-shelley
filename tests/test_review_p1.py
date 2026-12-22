"""Review findings P1-a..f, each with a regression test."""

import json

import httpx
import pytest

from conftest import SHELL
from fake import VM, ZERO, profile_record
from prunejuice_shelley import shell


def writes(env):
    return [
        (m, p) for m, p, _ in env.fake.log if m in ("PUT", "DELETE") or (m == "POST" and p == "/api/profiles")
    ]


def upgrade_tag(env, tag="v0.2291.5", commit="bbbbbbb0000000000000000000000000000000aa"):
    env.fake.version = {**env.fake.version, "tag": tag, "commit": commit}


# --- a. rename detection is repeated before a create; --force never makes a twin ------------------------------


def marked_twin(env, name="reviewer-renamed"):
    """A profile under another name that carries our marker for `reviewer`."""
    env.run("--write")
    env.fake.ui_rename("reviewer", name)


def test_a_marker_that_appears_between_the_plan_and_a_create_stops_the_create(env):
    gets = []

    def appear(method, path, fake):
        if (method, path) == ("GET", "/api/profiles"):
            gets.append(1)
            if len(gets) == 2:  # the pre-write re-GET
                marker = shell.marker("acme", "reviewer", "0" * 64, "v1", "abc1234", "1" * 64)
                fake.add(profile_record(name="moved-away", system_prompt=marker + "x"))

    env.fake.before.append(appear)
    code, item = env.one("--write")
    assert (code, item["action"], item["reason"]) == (4, "REFUSE", "renamed-target")
    assert writes(env) == [] and env.ledger_files() == []


def test_a_marker_that_appears_before_a_recreate_of_a_missing_profile_stops_it(env):
    env.run("--write")
    del env.fake.profiles["reviewer"]
    env.fake.before.clear()
    gets = []

    def appear(method, path, fake):
        if (method, path) == ("GET", "/api/profiles"):
            gets.append(1)
            if len(gets) == 2:
                marker = shell.marker("acme", "reviewer", "0" * 64, "v1", "abc1234", "1" * 64)
                fake.add(profile_record(name="moved-away", system_prompt=marker + "x"))

    env.fake.before.append(appear)
    posts = len(writes(env))
    code, item = env.one("--write")
    assert (code, item["reason"]) == (4, "renamed-target") and len(writes(env)) == posts


@pytest.mark.parametrize(
    "flags", [[], ["--write"], ["--write", "--force"], ["--force"], ["--write", "--adopt"]]
)
def test_force_does_not_create_a_twin_of_a_renamed_profile(env, flags):
    marked_twin(env)
    code, item = env.one(*flags)
    assert (item["action"], item["reason"]) == ("REFUSE", "renamed-target"), flags
    assert set(env.fake.profiles) == {"Default", "Assistant", "reviewer-renamed"}
    assert "rename it back or delete it" in item["detail"]


def test_after_the_human_renames_it_back_the_next_run_is_ok(env):
    marked_twin(env)
    env.fake.ui_rename("reviewer-renamed", "reviewer")
    assert env.one()[1]["action"] == "ok"


# --- b. a tag-only upgrade never turns a forced update into ok ------------------------------------------------


def test_a_tag_only_upgrade_does_not_hide_a_modified_managed_field_under_force(env):
    env.run("--write")
    env.fake.ui_edit("reviewer", thinking_level="low")  # a field the shell sets
    upgrade_tag(env)
    code, item = env.one("--force")
    assert (item["action"], item["reason"]) == ("update", "forced takeover")
    assert env.one("--write", "--force")[1]["action"] == "update"
    assert env.live["thinking_level"] == "high" and env.one()[1]["action"] == "ok"


def test_without_force_the_modified_field_is_still_a_refusal_under_a_tag_upgrade(env):
    env.run("--write")
    env.fake.ui_edit("reviewer", thinking_level="low")
    upgrade_tag(env)
    assert env.one()[1]["reason"] == "modified-target"


def test_a_tag_only_upgrade_with_an_untouched_profile_is_still_ok(env):
    env.run("--write")
    upgrade_tag(env)
    assert env.one()[1]["action"] == "ok" and env.one("--write")[0] == 0 and len(writes(env)) == 1


# --- c. redact first, then truncate -------------------------------------------------------------------------------

LONG = "exe0." + "LONGTOKEN-0123456789abcdef" * 20  # 525 characters, longer than any truncation limit


def fragments(secret, size=20):
    return {secret[i : i + size] for i in range(0, len(secret) - size)}


@pytest.mark.parametrize("pad", [0, 100, 250, 290, 299])
def test_a_long_token_in_the_dry_run_error_leaves_no_fragment(env, monkeypatch, pad):
    monkeypatch.setenv("ZZ_LONG", LONG)
    env.fake.tokens[VM] = LONG
    original = env.fake.serve

    def serve(via, method, raw_path, content, content_type):
        if raw_path == "/api/system-prompt/check":
            env.fake.requests.append((via, f"{method} {raw_path}"))
            msg = "x" * pad + LONG
            return httpx.Response(200, json={"error": {"line": 1, "column": 1, "message": msg}})
        return original(via, method, raw_path, content, content_type)

    env.fake.serve = serve
    code, out, err = env.prj("profiles", "--token-ref", "env:ZZ_LONG")
    text = out + err
    assert code == 4 or code == 1
    assert not [f for f in fragments(LONG) if f in text], "a piece of the token reached the output"


def test_a_long_token_in_an_api_error_leaves_no_fragment(env, monkeypatch):
    monkeypatch.setenv("ZZ_LONG", LONG)
    env.fake.tokens[VM] = LONG
    env.fake.faults.append(
        lambda m, p: httpx.Response(403, json={"error": "y" * 190 + LONG}) if p == "/api/tools" else None
    )
    code, out, err = env.prj("profiles", "--token-ref", "env:ZZ_LONG")
    assert code == 3 and not [f for f in fragments(LONG) if f in out + err]


def test_the_sink_redacts_the_head_and_the_tail_of_a_long_token_on_their_own():
    from prunejuice_shelley import output

    redact = output.redactor([LONG])
    assert not [f for f in fragments(LONG, 30) if f in redact("head " + LONG[:100] + " ... " + LONG[-100:])]
    assert redact("plain text") == "plain text"


# --- d. placeholders in name and enum fields are checked after binding -------------------------------------------


def test_a_placeholder_in_thinking_level_name_and_tool_override_binds_then_validates(env):
    env.properties.update({"site.level": "high", "site.state": "off", "site.who": "bound-name"})
    env.add(
        "reviewer",
        {
            "name": "{prj:prop.site.who}",
            "thinking_level": "{prj:prop.site.level}",
            "tool_overrides": {"bash": "{prj:prop.site.state}"},
        },
    )
    code, item = env.one("--write")
    assert (code, item["action"], item["name"]) == (0, "create", "bound-name")
    assert env.fake.profiles["bound-name"]["thinking_level"] == "high"
    assert env.fake.profiles["bound-name"]["tool_overrides"] == {"bash": "off"}


def test_the_offline_check_does_not_reject_a_placeholder_in_those_fields():
    raw = json.dumps(
        {"name": "{prj:prop.x}", "thinking_level": "{prj:prop.y}", "tool_overrides": {"bash": "{prj:prop.z}"}}
    ).encode()
    assert shell.check(raw) == []
    assert shell.check(json.dumps({"thinking_level": "extreme"}).encode())  # a plain bad value still fails
    assert shell.check(json.dumps({"name": "bad name!"}).encode())


@pytest.mark.parametrize(
    ("field", "value", "word"),
    [
        ("thinking_level", "extreme", "thinking_level"),
        ("name", "bad name!", "name"),
        ("tool_overrides", {"bash": "maybe"}, "bash"),
    ],
)
def test_a_bound_value_that_is_not_valid_is_refused_after_binding(env, field, value, word):
    env.properties["site.v"] = value if isinstance(value, str) else "maybe"
    shell_obj = (
        {field: "{prj:prop.site.v}"} if field != "tool_overrides" else {field: {"bash": "{prj:prop.site.v}"}}
    )
    env.add("reviewer", shell_obj)
    code, item = env.one("--write")
    assert (code, item["action"]) == (4, "invalid") and word in item["reason"] and env.fake.writes == []


# --- e. schema drift: an unknown live field; verification of the whole body ---------------------------------------


def test_a_live_field_this_plugin_does_not_know_refuses_the_save_and_names_it(env):
    env.run("--write")
    env.fake.profiles["reviewer"]["audit_mode"] = "strict"  # a field a newer Shelley added
    env.add("reviewer", SHELL, instructions="New prose.")
    code, item = env.one("--write")
    assert (code, item["action"], item["reason"]) == (4, "REFUSE", "unknown-live-field")
    assert "audit_mode" in item["detail"]
    assert "REFUSE unknown-live-field audit_mode" in env.run()[1]
    assert [w for w in writes(env) if w[0] == "PUT"] == [] and env.fake.profiles["reviewer"][
        "audit_mode"
    ] == "strict"


@pytest.mark.parametrize("flags", [["--force"], ["--adopt"], ["--force", "--adopt"]])
def test_no_flag_overrides_an_unknown_live_field(env, flags):
    env.run("--write")
    env.fake.profiles["reviewer"]["audit_mode"] = "strict"
    env.fake.ui_edit("reviewer", thinking_level="low")
    assert env.one("--write", *flags)[1]["reason"] == "unknown-live-field"


def test_an_unknown_field_that_appears_between_the_plan_and_the_write_stops_the_save(env):
    env.run("--write")
    env.add("reviewer", SHELL, instructions="New prose.")
    gets = []

    def drift(method, path, fake):
        if (method, path) == ("GET", "/api/profiles"):
            gets.append(1)
            if len(gets) == 2:
                fake.profiles["reviewer"]["audit_mode"] = "strict"

    env.fake.before.append(drift)
    code, item = env.one("--write")
    assert (code, item["reason"]) == (4, "unknown-live-field")
    assert [w for w in writes(env) if w[0] == "PUT"] == []


def test_the_known_read_only_fields_are_not_drift(env):
    env.run("--write")
    assert set(env.live) <= set(ZERO) | {"builtin", "default", "user_edited", "project"}
    assert env.one()[1]["action"] == "ok"


def test_the_whole_saved_body_is_verified_not_only_the_managed_fields(env):
    env.run("--write")
    env.add("reviewer", SHELL, instructions="New prose.")
    puts = []

    def clobber(method, path, fake):
        if method == "PUT":
            puts.append(1)
        elif puts and (method, path) == ("GET", "/api/profiles"):
            fake.profiles["reviewer"]["compact_nudge_tokens"] = 1  # not managed, but part of what was sent

    env.fake.before.append(clobber)
    code, item = env.one("--write")
    assert (code, item["action"], item["reason"]) == (3, "error", "verify")
    assert "compact_nudge_tokens" in item["detail"]


def test_a_create_is_verified_on_every_field_that_was_sent(env):
    posted = []

    def clobber(method, path, fake):
        if (method, path) == ("POST", "/api/profiles"):
            posted.append(1)
        elif posted and (method, path) == ("GET", "/api/profiles"):
            fake.profiles["reviewer"]["model"] = "other"

    env.fake.before.append(clobber)
    code, item = env.one("--write")
    assert (code, item["reason"]) == (3, "verify") and env.ledger_files() == []


# --- f. the plan states what leaves the machine -------------------------------------------------------------------


def test_the_plan_names_target_bytes_variables_and_the_remote_dry_run(env):
    env.add(
        "reviewer",
        {**SHELL, "voice_prompt": "label {prj:prop.site.label}"},
        instructions="Team {prj:team.name}.",
    )
    code, data = env.json()
    (vm,) = data["vms"]
    (item,) = vm["items"]
    assert vm["target"] == "https://zz-test-vm.shelley.exe.xyz"
    assert item["dry_run"] is True and item["check_bytes"] > 0 and item["body_bytes"] > item["check_bytes"]
    assert set(item["variables"]) >= {"team.name"} and all(isinstance(v, str) for v in item["variables"])
    assert "Acme" not in json.dumps(item) and "acme-label" not in json.dumps(item), "names only, never values"


def test_the_text_plan_says_it_too(env):
    code, text = env.run()
    assert "https://zz-test-vm.shelley.exe.xyz" in text
    assert (
        "leaves this machine: to https://zz-test-vm.shelley.exe.xyz; remote dry run: POST /api/system-prompt/check"
        in text
    )
    assert "save: " in text and "(the full body)" in text


def test_the_stated_body_size_is_the_size_actually_sent(env):
    env.run("--write")
    env.add("reviewer", SHELL, instructions="Different prose.")
    code, item = env.one()
    env.run("--write")
    (_, _, body) = [e for e in env.fake.log if e[0] == "PUT"][-1]
    assert item["body_bytes"] == len(json.dumps(body, ensure_ascii=False).encode())


def test_an_item_that_saves_nothing_still_reports_the_dry_run(env):
    env.run("--write")
    code, item = env.one()
    assert item["action"] == "ok" and item["dry_run"] is True and "body_bytes" not in item
    assert "nothing is saved" in env.run()[1]


def test_the_ssh_transport_is_named_as_the_target(env):
    code, data = env.json("--transport", "ssh")
    assert data["vms"][0]["target"] == "ssh zz-test-vm.exe.xyz (unix socket)"
