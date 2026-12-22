"""Review findings P1-a..f, each with a regression test."""


import pytest

from fake import profile_record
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
