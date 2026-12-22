"""ADR-040 §5: the `decide()` table, and what each row does end to end."""

import pytest

from conftest import SHELL
from fake import VM, profile_record
from prunejuice_shelley import core


class Entry:
    managed_sha256 = "A"


ENTRY = Entry()


@pytest.mark.parametrize(
    ("desired", "entry", "observed", "flags", "action", "code"),
    [
        ("A", None, None, {}, "create", ""),
        ("A", ENTRY, "A", {}, "ok", ""),
        ("B", ENTRY, "A", {}, "update", ""),
        ("A", None, "X", {}, "refuse", "unowned-target"),
        ("A", ENTRY, "X", {}, "refuse", "modified-target"),
        ("A", None, None, {"renamed": True}, "refuse", "renamed-target"),
        ("A", ENTRY, None, {"renamed": True}, "refuse", "renamed-target"),
        ("A", ENTRY, None, {}, "missing", ""),
        ("A", None, "A", {"adopt": True}, "adopt", ""),
        ("A", None, "X", {"adopt": True}, "refuse", "unowned-target"),
        (None, ENTRY, "A", {}, "orphan", ""),
        (None, ENTRY, "A", {"prune": True}, "prune", ""),
        (None, ENTRY, "X", {"prune": True}, "refuse", "modified-target"),
    ],
)
def test_decide_table(desired, entry, observed, flags, action, code):
    d = core.decide(desired, entry, observed, **flags)
    assert (d.action, d.code) == (action, code)


def test_a_second_write_with_unchanged_parts_is_ok_and_writes_nothing(env):
    assert env.run("--write")[0] == 0
    writes = len(env.fake.writes)
    code, item = env.one("--write")
    assert (code, item["action"]) == (0, "ok") and len(env.fake.writes) == writes


def test_update_when_the_parts_change(env):
    env.run("--write")
    env.add("reviewer", SHELL, instructions="Different prose.")
    assert env.one()[1]["action"] == "update"
    assert env.run("--write")[0] == 0 and env.one()[1]["action"] == "ok"


def test_unowned_target_is_refused_unless_adopted_or_forced(env):
    env.fake.add(profile_record(name="reviewer", voice_prompt="mine"))
    code, item = env.one()
    assert (code, item["action"], item["reason"]) == (1, "REFUSE", "unowned-target")
    assert env.one("--write")[0] == 4 and env.fake.profiles["reviewer"]["voice_prompt"] == "mine"
    code, item = env.one("--write", "--force")
    assert (
        (code, item["action"]) == (0, "update")
        and env.live["system_prompt"]
        and env.one()[1]["action"] == "ok"
    )


def test_adopt_records_only_when_the_content_is_identical(env):
    env.run("--write")
    for f in env.ledger_files():
        f.unlink()  # a crash between the write and the record
    code, item = env.one()
    assert (item["action"], item["reason"]) == ("REFUSE", "unowned-target") and "--adopt" in item["detail"]
    writes = len(env.fake.writes)
    code, item = env.one("--write", "--adopt")
    assert (code, item["action"]) == (0, "adopt") and len(env.fake.writes) == writes, "adopt writes nothing"
    assert env.one()[1]["action"] == "ok"
    # different content is never adopted
    for f in env.ledger_files():
        f.unlink()
    env.fake.ui_edit("reviewer", model="")
    env.fake.profiles["reviewer"]["system_prompt"] += " edit"
    assert env.one("--write", "--adopt")[1]["action"] == "REFUSE"


def test_modified_target_when_edited_in_the_ui_and_force_overwrites(env):
    env.run("--write")
    env.fake.ui_edit("reviewer", thinking_level="low")  # a field the shell sets
    code, item = env.one()
    assert (code, item["action"], item["reason"]) == (1, "REFUSE", "modified-target")
    assert env.one("--write")[0] == 4 and env.live["thinking_level"] == "low"
    assert env.one("--write", "--force")[0] == 0 and env.live["thinking_level"] == "high"


def test_an_edit_to_a_field_the_shell_does_not_set_is_not_a_modification(env):
    env.run("--write")
    env.fake.ui_edit("reviewer", compact_nudge_tokens=1234, cache_keep_warm_minutes=3)
    assert env.one()[1]["action"] == "ok"


def test_missing_profile_is_recreated_on_write(env):
    env.run("--write")
    del env.fake.profiles["reviewer"]
    assert env.one()[1]["action"] == "missing"
    code, item = env.one("--write")
    assert (code, item["action"]) == (0, "create") and "reviewer" in env.fake.profiles


def test_a_shell_that_gains_a_field_is_an_update_not_a_modification(env):
    env.run("--write")
    env.add("reviewer", {**SHELL, "voice_prompt": "new field"})
    assert env.one()[1]["action"] == "update"
    env.run("--write")
    assert env.live["voice_prompt"] == "new field" and env.one()[1]["action"] == "ok"


def test_prune_touches_only_ledger_entries(env):
    env.fake.add(profile_record(name="zz-someone-elses"))
    env.run("--write")
    [env.remove(n) for n in list(env.names)]
    code, acts = env.actions("--write", "--prune")
    assert acts == {(VM, "reviewer"): ("delete", "deleted")} and code == 0
    assert set(env.fake.profiles) == {"Default", "Assistant", "zz-someone-elses"}


def test_prune_refuses_a_profile_edited_on_the_vm_unless_forced(env):
    env.run("--write")
    [env.remove(n) for n in list(env.names)]
    env.fake.ui_edit("reviewer", thinking_level="low")
    code, acts = env.actions("--write", "--prune")
    assert (
        code == 4
        and acts[(VM, "reviewer")] == ("REFUSE", "modified-target")
        and "reviewer" in env.fake.profiles
    )
    assert env.actions("--write", "--prune", "--force")[0] == 0 and "reviewer" not in env.fake.profiles


def test_prune_drops_the_entry_of_a_profile_already_gone(env):
    env.run("--write")
    [env.remove(n) for n in list(env.names)]
    del env.fake.profiles["reviewer"]
    code, acts = env.actions("--write", "--prune")
    assert code == 0 and acts[(VM, "reviewer")][0] == "forget" and env.ledger_files() == []


def test_without_prune_an_orphan_is_only_reported(env):
    env.run("--write")
    [env.remove(n) for n in list(env.names)]
    code, acts = env.actions("--write")
    assert code == 0 and acts[(VM, "reviewer")][0] == "orphan" and "reviewer" in env.fake.profiles


def test_deleting_the_default_profile_is_refused_before_shelley_is_asked(env):
    env.run("--write")
    [env.remove(n) for n in list(env.names)]
    env.fake.profiles["reviewer"]["default"] = True  # someone made it the default: Shelley answers 409
    code, acts = env.actions("--write", "--prune")
    assert code == 4 and acts[(VM, "reviewer")] == ("REFUSE", "protected-target")
    assert "reviewer" in env.fake.profiles


@pytest.mark.parametrize("name", ["Default", "Assistant"])
def test_builtins_are_never_touched(env, name):
    env.add("reviewer", {**SHELL, "name": name})
    code, item = env.one("--write", "--force")
    assert (code, item["action"], item["reason"]) == (4, "REFUSE", "protected-target")
    assert env.fake.writes == []


def test_a_project_profile_is_never_overwritten_even_with_force(env):
    env.fake.add(profile_record(name="reviewer", project=True))
    code, item = env.one("--write", "--force")
    assert (code, item["action"], item["reason"]) == (4, "REFUSE", "protected-target")
    assert env.fake.writes == []


def test_two_profiles_may_not_share_a_shelley_name(env):
    env.add("other", {**SHELL, "name": "reviewer"})
    code, acts = env.actions("--write")
    assert code == 4 and sorted(a for a, _ in acts.values()) == ["create", "invalid"]


def test_the_ledger_holds_hashes_and_ids_never_text(env):
    env.run("--write")
    (path,) = env.ledger_files()
    text = path.read_text()
    assert "Review the change" not in text and "prj:managed" not in text
    import json

    entry = json.loads(text)
    assert entry["format"] == "shelley-profile" and entry["target"] == VM and entry["team"] == "acme"
    assert {
        "plugin",
        "plugin_version",
        "ref",
        "name",
        "managed_sha256",
        "source_digest",
        "written_at",
    } <= set(entry)
    assert path.parent.parts[-3:] == ("receipts", "profile", "shelley")


def test_adopt_decisions_record_ownership_including_force_over_identical_content(env):
    """Core answers `adopt` (not `ok`) for identical content with no ledger entry, with --adopt or --force."""
    for flags in (["--adopt"], ["--force"], ["--force", "--adopt"]):
        env.run("--write")
        for f in env.ledger_files():
            f.unlink()  # the live profile is identical, prj has no record
        writes = len(env.fake.writes)
        code, item = env.one("--write", *flags)
        assert (code, item["action"]) == (0, "adopt"), flags
        assert len(env.fake.writes) == writes, "adopting writes nothing"
        assert len(env.ledger_files()) == 1, flags
        assert env.one()[1]["action"] == "ok"
        env.fake.profiles.pop("reviewer")
        for f in env.ledger_files():
            f.unlink()


def test_a_stale_ledger_entry_over_identical_live_content_is_refreshed_under_force(env):
    env.run("--write")
    (path,) = env.ledger_files()
    import json

    entry = json.loads(path.read_text())
    entry["managed_sha256"] = (
        "0" * 64
    )  # a ledger that no longer matches what is live (which equals the desire)
    path.write_text(json.dumps(entry))
    assert env.one()[1]["reason"] == "modified-target"
    assert env.one("--write", "--force")[1]["action"] == "adopt"
    assert env.one()[1]["action"] == "ok"
