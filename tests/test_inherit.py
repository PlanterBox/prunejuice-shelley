"""A create starts from the live Default's settings (keep-warm, compaction), not Shelley's zero values."""

import json

from conftest import SHELL
from fake import VM, profile_record

INHERITED = {
    "cache_keep_warm_minutes": 20,
    "compact_nudge_tokens": 130000,
    "idle_compaction_minutes": 8,
    "idle_compaction_prompt": "Think of this as defragmenting: keep what you would regret losing.",
    "disable_notifications": True,
}


def post_body(env):
    return next(b for m, p, b in env.fake.log if (m, p) == ("POST", "/api/profiles"))


def test_a_create_body_carries_defaults_keep_warm_and_compaction_values(env):
    assert env.run("--write")[0] == 0
    body = post_body(env)
    for key, value in INHERITED.items():
        assert body[key] == value and env.live[key] == value, key


def test_the_name_and_the_prompt_are_prjs_own_not_the_defaults(env):
    env.run("--write")
    body = post_body(env)
    assert body["name"] == "reviewer" and "the Default's own prompt" not in body["system_prompt"]
    assert body["system_prompt"].startswith("{{- /* prj:managed")
    assert not {"builtin", "default", "user_edited", "project"} & set(body)


def test_a_shell_value_overrides_the_inherited_one(env):
    env.add("reviewer", {**SHELL, "cache_keep_warm_minutes": 5, "idle_compaction_prompt": "mine"})
    env.run("--write")
    assert env.live["cache_keep_warm_minutes"] == 5 and env.live["idle_compaction_prompt"] == "mine"
    assert env.live["compact_nudge_tokens"] == 130000, "the others are still inherited"


def test_inherited_settings_are_not_managed(env):
    env.run("--write")
    (path,) = env.ledger_files()
    fields = json.loads(path.read_text())["managed_fields"]
    assert not set(INHERITED) & set(fields)
    assert {"name", "system_prompt"} <= set(fields)
    env.fake.ui_edit("reviewer", cache_keep_warm_minutes=3, compact_nudge_tokens=1)  # tuned in the UI
    assert env.one()[1]["action"] == "ok", "an edit to an inherited, unmanaged setting is not a modification"


def test_a_set_shell_value_is_managed_but_an_inherited_one_never_becomes_so(env):
    env.add("reviewer", {**SHELL, "cache_keep_warm_minutes": 5})
    env.run("--write")
    (path,) = env.ledger_files()
    fields = json.loads(path.read_text())["managed_fields"]
    assert "cache_keep_warm_minutes" in fields and "compact_nudge_tokens" not in fields


def test_an_update_keeps_the_live_values_not_defaults(env):
    env.run("--write")
    env.fake.ui_edit("reviewer", cache_keep_warm_minutes=3)
    env.add("reviewer", SHELL, instructions="New prose.")
    env.run("--write")
    assert env.live["cache_keep_warm_minutes"] == 3, "an update overlays the live object, as before"


def test_the_plan_says_the_other_settings_come_from_default(env):
    code, text = env.run()
    assert "-- other settings copied from Default" in text
    code, item = env.one()
    assert item["detail"] == "other settings copied from Default"
    env.run("--write")
    assert "copied from Default" not in env.run()[1], "only a create inherits"


def test_a_recreate_of_a_missing_profile_inherits_too(env):
    env.run("--write")
    del env.fake.profiles["reviewer"]
    code, item = env.one("--write")
    assert item["action"] == "create" and env.live["cache_keep_warm_minutes"] == 20


def test_the_default_is_found_by_its_flag_when_it_was_renamed(env):
    env.fake.ui_rename("Default", "Base")
    env.fake.profiles["Base"]["cache_keep_warm_minutes"] = 33
    env.run("--write")
    assert env.live["cache_keep_warm_minutes"] == 33


def test_without_any_default_the_plan_says_so_and_the_body_is_the_shells(env):
    del env.fake.profiles["Default"]
    code, item = env.one("--write")
    assert "zero values" in item["detail"] and code == 0
    assert env.live["cache_keep_warm_minutes"] == 0


def test_the_stated_body_size_includes_the_inherited_fields(env):
    code, item = env.one()
    env.run("--write")
    assert item["body_bytes"] == len(json.dumps(post_body(env), ensure_ascii=False).encode())


def test_a_secret_in_the_defaults_settings_is_not_copied_into_a_save(env):
    env.fake.profiles["Default"]["idle_compaction_prompt"] = "ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"
    code, item = env.one("--write")
    assert item["action"] == "invalid" and "secret" in item["reason"] and env.fake.writes == []
    assert VM and profile_record
