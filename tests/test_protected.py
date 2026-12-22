"""Built-in, default and project profiles are never overwritten or deleted; no flag overrides that."""

import pytest

from conftest import SHELL
from fake import VM, profile_record

FLAGS = ["builtin", "default", "project"]


def sends(env):
    return [m for m, _, _ in env.fake.log if m in ("POST", "PUT", "DELETE") and True]


def writes(env):
    return [
        (m, p) for m, p, _ in env.fake.log if m in ("PUT", "DELETE") or (m == "POST" and p == "/api/profiles")
    ]


@pytest.mark.parametrize("flag", FLAGS)
@pytest.mark.parametrize("extra", [[], ["--force"], ["--adopt"], ["--force", "--adopt"]])
def test_a_protected_live_profile_of_a_desired_name_is_refused_even_with_force(env, flag, extra):
    env.fake.add(profile_record(name="reviewer", **{flag: True}))
    code, item = env.one("--write", *extra)
    assert (code, item["action"], item["reason"]) == (4, "REFUSE", "protected-target")
    assert writes(env) == [] and env.ledger_files() == []


@pytest.mark.parametrize("flag", FLAGS)
def test_a_forced_prune_never_deletes_a_protected_profile(env, flag):
    env.run("--write")
    env.remove("reviewer")
    env.fake.profiles["reviewer"][flag] = True  # it became protected after prj wrote it
    for args in (["--prune"], ["--prune", "--force"]):
        code, acts = env.actions("--write", *args)
        assert acts[(VM, "reviewer")] == ("REFUSE", "protected-target"), args
        assert code == 4
    assert not [w for w in writes(env) if w[0] == "DELETE"] and "reviewer" in env.fake.profiles


def test_the_plan_of_a_forced_prune_says_refuse_not_delete(env):
    env.run("--write")
    env.remove("reviewer")
    env.fake.profiles["reviewer"]["project"] = True
    code, acts = env.actions("--prune", "--force")
    assert acts[(VM, "reviewer")] == ("REFUSE", "protected-target")


@pytest.mark.parametrize("flag", FLAGS)
def test_a_flag_that_flips_between_the_plan_and_the_write_stops_the_save(env, flag):
    env.run("--write")
    env.add("reviewer", SHELL, instructions="New prose.")
    gets = []

    def flip(method, path, fake):
        if (method, path) == ("GET", "/api/profiles"):
            gets.append(1)
            if len(gets) == 2:  # the pre-write re-GET: only a protection flag changes
                fake.profiles["reviewer"][flag] = True

    env.fake.before.append(flip)
    code, item = env.one("--write")
    assert (code, item["action"], item["reason"]) == (4, "REFUSE", "protected-target")
    assert [w for w in writes(env) if w[0] == "PUT"] == []


@pytest.mark.parametrize("flag", FLAGS)
def test_a_flag_that_flips_before_a_delete_stops_the_delete(env, flag):
    env.run("--write")
    env.remove("reviewer")
    gets = []

    def flip(method, path, fake):
        if (method, path) == ("GET", "/api/profiles"):
            gets.append(1)
            if len(gets) == 2:
                fake.profiles["reviewer"][flag] = True

    env.fake.before.append(flip)
    code, acts = env.actions("--write", "--prune")
    assert acts[(VM, "reviewer")][0] == "REFUSE" and code == 4
    assert not [w for w in writes(env) if w[0] == "DELETE"]


@pytest.mark.parametrize("name", ["Default", "Assistant"])
def test_a_shell_naming_a_builtin_is_refused_as_protected(env, name):
    env.add("reviewer", {**SHELL, "name": name})
    code, item = env.one("--write", "--force")
    assert (code, item["action"], item["reason"]) == (4, "REFUSE", "protected-target")
    assert writes(env) == []
