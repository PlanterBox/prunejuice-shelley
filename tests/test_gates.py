"""ADR-040 "Shelley gates (C, prunejuice-shelley, against a strict fake of the API)", one named test each."""

import json

import httpx
import pytest

from conftest import INSTRUCTIONS, SHELL, composed
from fake import READ_ONLY, VM, ZERO
from prunejuice_shelley import shell

MARKER = r"^\{\{- /\* prj:managed team=acme profile=reviewer base=[0-9a-f]{64} tag=v0\.2284\.940706774 commit=838dfc4 src=[0-9a-f]{64} \*/ -\}\}"


def posted(env):
    return [(m, p, b) for m, p, b in env.fake.log if m in ("POST", "PUT", "DELETE") and "/check" not in p]


# --- 1. unknown field => 400 in the fake, and the plugin never sends read-only fields ----------------------


def test_unknown_field_is_a_400_in_the_fake_and_the_plugin_never_sends_read_only_fields(env):
    assert env.run("--write")[0] == 0
    env.fake.ui_edit("reviewer", voice_prompt="edited in the UI")  # unmanaged: the next write must keep it
    env.add("reviewer", {**SHELL, "model": ""}, instructions=INSTRUCTIONS + "\nMore.")
    assert env.run("--write")[0] == 0
    saves = posted(env)
    assert [m for m, _, _ in saves] == ["POST", "PUT"]
    for _, _, body in saves:
        assert set(body) <= set(ZERO), "a field Shelley's strict decoder would reject"
        assert not set(body) & set(READ_ONLY), "a read-only field was sent"


@pytest.mark.parametrize(
    "bad", [{"bogus_field": 1}, {"builtin": False}, {"user_edited": True}, {"project": False}]
)
def test_a_shell_with_unknown_or_read_only_fields_is_never_sent(env, bad):
    env.add("reviewer", {**SHELL, **bad})
    code, item = env.one("--write")
    assert (code, item["action"]) == (4, "invalid") and "profile-native" in item["reason"]
    assert env.fake.writes == [] and env.ledger_files() == []


# --- 2. the PUT body is the live object with the shell overlaid, every field present ----------------------


def test_put_body_equals_the_live_object_with_the_shell_overlaid_every_field_present(env):
    assert env.run("--write")[0] == 0
    env.fake.ui_edit(
        "reviewer", compact_nudge_tokens=777, idle_compaction_prompt="tuned in the UI", voice_prompt="v"
    )
    before = {k: v for k, v in env.fake.profiles["reviewer"].items() if k not in READ_ONLY}
    env.add("reviewer", {**SHELL, "thinking_level": "low"}, instructions="Changed prose.")
    assert env.run("--write")[0] == 0
    (_, _, body) = [s for s in posted(env) if s[0] == "PUT"][0]
    expected = {**before, "thinking_level": "low", "system_prompt": body["system_prompt"]}
    assert body == expected
    assert set(body) == set(ZERO), "PUT is a full replace: every writable field must be present"
    assert body["compact_nudge_tokens"] == 777 and body["voice_prompt"] == "v"  # the UI's tuning survives
    assert body["system_prompt"].endswith("\n\nChanged prose.\n")


# --- 3. braces ---------------------------------------------------------------------------------------------


def test_instructions_with_braces_arrive_escaped_and_the_shells_own_variables_unchanged(env):
    env.add("reviewer", instructions="Use {{.Foo}} and {{braces}} literally.")
    assert env.run("--write")[0] == 0
    saved = env.live["system_prompt"]
    assert saved.endswith('Use {{"{{"}}.Foo}} and {{"{{"}}braces}} literally.\n')
    custom = {
        **SHELL,
        "system_prompt": "cwd={{.WorkingDirectory}} label={prj:prop.site.label}\n{prj:instructions}\n{{if .GitInfo}}git{{end}}",
    }
    env.add("reviewer", custom, instructions="Hold {{this}}.")
    assert env.run("--write", "--force")[0] == 0
    saved = env.live["system_prompt"]
    assert "cwd={{.WorkingDirectory}} label=acme-label\n" in saved
    assert saved.endswith('Hold {{"{{"}}this}}.\n\n{{if .GitInfo}}git{{end}}')


def test_a_bound_value_with_braces_cannot_open_a_template_action(env):
    env.properties["site.label"] = "x{{.Evil}}y"
    env.add(
        "reviewer",
        {
            **SHELL,
            "system_prompt": "L={prj:prop.site.label}\n{prj:instructions}",
            "voice_prompt": "{prj:prop.site.label}",
        },
    )
    assert env.run("--write")[0] == 0
    assert 'L=x{{"{{"}}.Evil}}y\n' in env.live["system_prompt"]
    assert env.live["voice_prompt"] == "x{{.Evil}}y"  # a plain JSON value is not a template


# --- 4. a change between the plan's GET and the pre-write re-GET => refused, nothing written ---------------


@pytest.mark.parametrize("what", ["create", "update-managed", "update-unmanaged"])
def test_change_between_the_plans_get_and_the_pre_write_reget_is_refused_and_nothing_is_written(env, what):
    if what != "create":
        assert env.run("--write")[0] == 0
        env.add("reviewer", SHELL, instructions="New prose.")
    writes_before, gets = len(posted(env)), []

    def sneak(method, path, fake):
        if (method, path) == ("GET", "/api/profiles"):
            gets.append(1)
            if len(gets) == 2:  # the re-GET right before the save
                if what == "create":
                    fake.add(__import__("fake").profile_record(name="reviewer"))
                else:
                    fake.ui_edit(
                        "reviewer",
                        **(
                            {"system_prompt": "edited"} if what == "update-managed" else {"voice_prompt": "v"}
                        ),
                    )

    env.fake.before.append(sneak)
    ledger = [f.read_text() for f in env.ledger_files()]
    code, item = env.one("--write")
    assert (code, item["action"], item["reason"]) == (4, "REFUSE", "changed-since-plan")
    assert len(posted(env)) == writes_before, "something was written"
    assert (
        json.dumps(env.fake.profiles, sort_keys=True) != ""
        and [f.read_text() for f in env.ledger_files()] == ledger
    )
    if what != "create":
        assert env.fake.profiles["reviewer"]["system_prompt"] != "New prose."


# --- 5. a POST answered 409 => re-plan, which gives unowned-target ------------------------------------------


def test_post_answered_409_replans_to_unowned_target(env):
    def create_in_between(method, path, fake):
        if (method, path) == ("POST", "/api/profiles"):
            fake.add(__import__("fake").profile_record(name="reviewer", voice_prompt="someone else's"))

    env.fake.before.append(create_in_between)
    code, item = env.one("--write")
    assert (code, item["action"], item["reason"]) == (4, "REFUSE", "unowned-target")
    assert env.fake.profiles["reviewer"]["voice_prompt"] == "someone else's" and env.ledger_files() == []
    env.fake.before.clear()
    code, item = env.one()  # and a fresh plan agrees
    assert (item["action"], item["reason"]) == ("REFUSE", "unowned-target")


# --- 6. renames ---------------------------------------------------------------------------------------------


def test_a_rename_in_the_ui_is_renamed_target_and_never_a_twin(env):
    assert env.run("--write")[0] == 0
    env.fake.ui_rename("reviewer", "reviewer-renamed")  # a new profile plus a delete, as in the UI
    for flags in ([], ["--write"], ["--write", "--adopt"]):
        code, item = env.one(*flags)
        assert (item["action"], item["reason"]) == ("REFUSE", "renamed-target"), flags
    assert set(env.fake.profiles) == {"Default", "Assistant", "reviewer-renamed"}, "a twin was made"
    assert [m for m, _, _ in posted(env)] == ["POST"]  # only the first, original write


def test_force_is_the_only_way_past_a_rename_and_says_the_old_profile_stays(env):
    assert env.run("--write")[0] == 0
    env.fake.ui_rename("reviewer", "reviewer-renamed")
    code, item = env.one("--write", "--force")
    assert (code, item["action"]) == (0, "create") and "reviewer-renamed" in item["reason"]
    assert {"reviewer", "reviewer-renamed"} <= set(env.fake.profiles)


def test_a_catalog_rename_posts_the_new_profile_and_the_old_is_an_orphan_until_prune_deletes_it(env):
    assert env.run("--write")[0] == 0
    env.add("lead")  # the catalog renamed reviewer -> lead
    env.remove("reviewer")
    code, acts = env.actions()
    assert acts == {
        (VM, "lead"): ("create", ""),
        (VM, "reviewer"): ("orphan", "nothing in the catalog wants it"),
    }
    assert env.run("--write")[0] == 0
    assert {"lead", "reviewer"} <= set(env.fake.profiles), "without --prune the old profile stays"
    assert env.actions()[1][(VM, "reviewer")][0] == "orphan"
    code, acts = env.actions("--write", "--prune")
    assert code == 0 and acts[(VM, "reviewer")][0] == "delete" and acts[(VM, "lead")][0] == "ok"
    assert "reviewer" not in env.fake.profiles and "lead" in env.fake.profiles
    assert env.actions()[0] == 0 and (VM, "reviewer") not in env.actions()[1]


# --- 7. the composed prompt ---------------------------------------------------------------------------------


def test_composed_prompt_is_exactly_marker_default_blank_line_escaped_instructions_and_checked_before_any_write(
    env,
):
    assert env.run("--write")[0] == 0
    saved = env.live["system_prompt"]
    import re

    assert re.match(MARKER, saved)
    assert saved == composed(env)
    assert saved == (
        saved[: saved.index("*/ -}}") + 6]
        + env.fake.default_template.rstrip("\n")
        + "\n\n"
        + env.rendered(INSTRUCTIONS).replace("{{", '{{"{{"}}')
    )
    first_write = next(i for i, (_, r) in enumerate(env.fake.requests) if r.startswith("POST /api/profiles"))
    check = next(i for i, (_, r) in enumerate(env.fake.requests) if r == "POST /api/system-prompt/check")
    assert check < first_write and env.fake.checks[-1] == saved, (
        "the dry run must see the exact prompt before the save"
    )


def test_a_prompt_shelley_refuses_in_the_dry_run_is_never_written(env):
    env.fake.default_template = "{{if .IsExeDev}}unterminated"  # the live Default itself no longer compiles
    code, item = env.one("--write")
    assert (code, item["action"]) == (4, "invalid") and "dry run" in item["reason"]
    assert env.fake.writes == []


# --- 8. base drift --------------------------------------------------------------------------------------------


def upgrade(env, tag="v0.2290.111111111", commit="aaaaaaa0000000000000000000000000000000ff", template=True):
    env.fake.version = {**env.fake.version, "tag": tag, "commit": commit}
    if template:
        env.fake.default_template += "A new paragraph from a Shelley upgrade.\n\n"


def test_a_changed_default_is_a_low_alarm_update_naming_both_builds_and_status_reports_it(env):
    assert env.run("--write")[0] == 0
    assert env.one()[1]["action"] == "ok"
    assert env.json(action="status")[1]["ok"] is True
    upgrade(env)
    code, item = env.one()
    assert (code, item["action"], item["change"]) == (1, "update", "base")
    assert item["reason"] == "Shelley upgraded v0.2284.940706774 \u2192 v0.2290.111111111"
    assert "update (Shelley upgraded v0.2284.940706774 \u2192 v0.2290.111111111)" in env.run()[1]
    code, status = env.json(action="status")
    (finding,) = status["vms"][0]["findings"]
    assert code == 1 and finding["code"] == "shelley-base-changed"
    assert "v0.2284.940706774" in finding["message"] and "v0.2290.111111111" in finding["message"]
    assert "shelley-base-changed" in env.run(action="status")[1]
    assert env.run("--write")[0] == 0
    assert env.live["system_prompt"] == composed(env) and env.one()[1]["action"] == "ok"
    assert " tag=v0.2290.111111111 commit=aaaaaaa src=" in env.live["system_prompt"]
    assert env.json(action="status")[0] == 0


def test_a_template_change_on_the_same_build_is_named(env):
    env.run("--write")
    upgrade(env, tag="v0.2284.940706774", template=True)  # the template moved, the tag did not
    assert env.one()[1]["reason"] == "Shelley's Default changed on v0.2284.940706774"


def test_a_shelley_upgrade_with_an_unchanged_default_is_ok_and_writes_nothing(env):
    env.run("--write")
    recorded = env.live["system_prompt"]
    writes = len(env.fake.writes)
    upgrade(env, tag="v0.2291.5", commit="bbbbbbb0000000000000000000000000000000aa", template=False)
    code, item = env.one()
    assert (code, item["action"]) == (0, "ok")
    assert item["reason"] == "Shelley v0.2291.5; recorded v0.2284.940706774"
    assert "ok (Shelley v0.2291.5; recorded v0.2284.940706774)" in env.run()[1]
    assert (
        env.run("--write")[0] == 0
        and len(env.fake.writes) == writes
        and env.live["system_prompt"] == recorded
    )
    assert " tag=v0.2284.940706774 commit=838dfc4 " in env.live["system_prompt"], (
        "the marker keeps the last write"
    )
    code, status = env.json(action="status")
    assert code == 0 and status["ok"] is True and status["vms"][0]["findings"] == []
    (info,) = status["vms"][0]["info"]
    assert info["code"] == "shelley-tag-differs" and "v0.2291.5" in info["message"]
    assert "info:" in env.run(action="status")[1]


def test_a_content_change_during_a_tag_only_upgrade_writes_the_current_tag_without_alarm(env):
    env.run("--write")
    upgrade(env, tag="v0.2291.5", commit="bbbbbbb0000000000000000000000000000000aa", template=False)
    env.add("reviewer", SHELL, instructions="New prose.")
    code, item = env.one()
    assert (item["action"], item["change"], item.get("reason", "")) == ("update", "content", "")
    assert env.run("--write")[0] == 0
    assert " tag=v0.2291.5 commit=bbbbbbb " in env.live["system_prompt"] and env.one()[1]["action"] == "ok"


def test_a_content_change_is_distinct_from_a_shelley_upgrade(env):
    env.run("--write")
    env.add("reviewer", SHELL, instructions="New prose.")
    code, item = env.one()
    assert (item["action"], item["change"], item.get("reason", "")) == ("update", "content", "")
    upgrade(env)
    code, item = env.one()
    assert item["change"] == "both" and item["reason"].startswith("content changed; Shelley upgraded v0.2284")
    assert env.run("--write")[0] == 0 and env.one()[1]["action"] == "ok"


def test_the_default_comes_from_the_unparameterised_endpoint_and_the_build_from_version(env):
    env.run("--write")
    gets = [r for _, r in env.fake.requests if r.startswith("GET")]
    assert "GET /api/system-prompt" in gets and "GET /version" in gets
    assert not any("?profile" in r for r in gets), "Shelley ignores the profile parameter: it is not sent"


def test_an_unknown_build_is_recorded_as_unknown_not_an_error(env):
    env.fake.faults.append(
        lambda m, p: httpx.Response(404, json={"error": "nope"}) if p == "/version" else None
    )
    assert env.run("--write")[0] == 0
    assert " tag=unknown commit=unknown src=" in env.live["system_prompt"]


def test_the_dry_run_error_names_line_column_and_message_in_the_refusal(env):
    env.fake.default_template = "first line\n  {{.NoSuchVar}}\n"
    code, item = env.one("--write")
    assert (code, item["action"]) == (4, "invalid")
    assert "refuses the composed prompt at line 2, column 3: unknown variable .NoSuchVar" in item["reason"]
    assert env.fake.writes == []
    assert "line 2, column 3" in env.run()[1]


# --- 9. the marker; the ledger decides -----------------------------------------------------------------------


def test_with_the_marker_stripped_from_a_live_object_the_ledger_still_decides(env):
    assert env.run("--write")[0] == 0
    stripped = shell.MARKER_RE.sub("", env.live["system_prompt"])
    assert stripped != env.live["system_prompt"]
    env.fake.ui_edit("reviewer", system_prompt=stripped)
    code, item = env.one()
    assert (item["action"], item["reason"]) == ("REFUSE", "modified-target")  # not "create", not "unowned"
    assert env.one("--write", "--force")[1]["action"] == "update"
    assert shell.MARKER_RE.search(env.live["system_prompt"]) and env.one()[1]["action"] == "ok"
    # and if the stripped profile was also renamed away the marker cannot find it: missing, recreated once
    env.fake.ui_rename("reviewer", "other")
    env.fake.profiles["other"]["system_prompt"] = stripped
    assert env.one()[1]["action"] == "missing"


def test_the_marker_survives_a_write_and_renders_as_a_go_comment(env):
    env.run("--write")
    assert env.live["system_prompt"].startswith("{{- /* prj:managed team=acme profile=reviewer base=")
    assert " tag=v0.2284.940706774 commit=838dfc4 src=" in env.live["system_prompt"]
    assert env.live["system_prompt"].count("prj:managed") == 1


# --- 10. transport --------------------------------------------------------------------------------------------


def test_every_request_carries_x_shelley_request_1(env):
    env.run("--write")
    env.run("--write")
    assert len(env.fake.headers_seen) >= 8
    assert all(h.get("X-Shelley-Request", h.get("x-shelley-request")) == "1" for h in env.fake.headers_seen)
    assert {r.split()[0] for _, r in env.fake.requests} == {"GET", "POST"}


def test_only_https_requests_to_the_vm_host_with_the_token_header(env):
    env.run()
    assert env.fake.headers_seen and all(
        h.get("x-exedev-authorization") == "Bearer " + __import__("fake").TOKEN for h in env.fake.headers_seen
    )
    assert {via for via, _ in env.fake.requests} == {"https"}


def test_the_plan_reads_only(env):
    code, text = env.run()
    assert code == 1
    assert (
        env.fake.writes == []
        and env.ledger_files() == []
        and not any(p["name"] == "reviewer" for p in env.fake.profiles.values())
    )
    assert {r.split()[0] for _, r in env.fake.requests} == {"GET", "POST"}
    assert all(r.endswith("/api/system-prompt/check") for _, r in env.fake.requests if r.startswith("POST"))
    assert "leave this machine" in text


def test_a_write_verifies_by_reading_back(env):
    sent = []
    env.fake.before.append(lambda m, p, f: sent.append(m + p))
    env.run("--write")
    assert sent[-1] == "GET/api/profiles" and "POST/api/profiles" in sent


def test_a_write_that_does_not_read_back_as_written_is_not_recorded(env):
    def lose(method, path, fake):
        if method == "GET" and "POST/api/profiles" in "".join(m + p for m, p, _ in fake.log):
            fake.profiles["reviewer"]["system_prompt"] = "mangled after the save"

    env.fake.before.append(lose)
    code, item = env.one("--write")
    assert (code, item["action"], item["reason"]) == (3, "error", "verify") and env.ledger_files() == []


def test_the_dry_run_check_only_runs_on_profiles_that_pass_offline(env):
    env.add("reviewer", {**SHELL, "bogus": 1})
    env.run()
    assert env.fake.checks == []


def test_a_profile_json_error_from_shelley_is_a_failure_exit_3(env):
    env.fake.faults.append(
        lambda m, p: httpx.Response(500, json={"error": "boom"}) if m == "GET" and p == "/api/tools" else None
    )
    code, text = env.run()
    assert code == 3 and "HTTP 500" in text and "boom" in text
