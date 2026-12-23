"""Every destination is validated against the TEAM's own `shelley.vms`, before any credential or transport."""

import json

import pytest

from conftest import KEY
from fake import VM

OTHER = "zz-unlisted-vm"


def untouched(env):
    """No network, no process (no keychain read, no signing, no ssh), nothing recorded."""
    assert env.fake.requests == [] and env.proc_calls == [] and env.signed == []


@pytest.mark.parametrize(("action", "flags"), [("profiles", []), ("status", []), ("status", ["--offline"])])
def test_an_unlisted_vm_is_refused_before_any_credential_or_transport(env, action, flags):
    env.fake.vms.add(OTHER)
    env.properties["shelley.signing-key"] = KEY
    code, out, err = env.prj(action, "--vm", OTHER, *flags)
    assert code == 2 and OTHER in out + err and "shelley.vms" in out + err
    untouched(env)


def test_status_never_probes_an_unlisted_vm_even_with_the_ssh_transport(env):
    code, out, err = env.prj("status", "--vm", OTHER, "--transport", "ssh")
    assert code == 2
    untouched(env)


def test_a_listed_vm_may_still_be_selected(env):
    assert env.prj("profiles", "--vm", VM)[0] == 1
    assert env.prj("status", "--vm", VM)[0] in (0, 1)


def test_a_project_level_shelley_vms_cannot_redirect_the_team(env):
    env.fake.vms.add(OTHER)
    env.project_props = {"shelley.vms": [OTHER]}
    code, out, err = env.prj("profiles", "--json", scope=("--project", "pa"))
    data = json.loads(out)
    assert [v["vm"] for v in data["vms"]] == [VM]
    assert all(host.startswith(VM) for host in {h["host"] for h in env.fake.headers_seen if "host" in h})
    code, out, err = env.prj("status", "--json", scope=("--project", "pa"))
    assert [v["vm"] for v in json.loads(out)["vms"]] == [VM]
    code, out, err = env.prj("profiles", "--vm", OTHER, scope=("--project", "pa"))
    assert code == 2


def test_a_project_level_signing_key_cannot_replace_the_teams_credential_choice(env):
    env.project_props = {"shelley.signing-key": KEY}
    env.prj("profiles", scope=("--project", "pa"))
    assert env.signed == [], "the key is a team property"


@pytest.mark.parametrize(
    "flags", [[], ["--write"], ["--signing-key", KEY], ["--signing-key", KEY, "--write"]]
)
def test_token_refuses_a_vm_the_team_does_not_list(env, flags):
    code, out, err = env.prj("token", OTHER, *flags)
    assert code == 2 and "shelley.vms" in out + err
    untouched(env)
    assert env.minted == []


def test_token_for_a_listed_vm_still_works_and_needs_a_team(env):
    assert env.prj("token", VM)[0] == 0
    code, out, err = env.prj("token", VM, scope=("--team", "nonesuch"))
    assert code != 0 and env.proc_calls == []


def test_token_is_checked_against_the_teams_vms_not_the_projects(env):
    env.project_props = {"shelley.vms": [OTHER]}
    assert env.prj("token", OTHER, scope=("--project", "pa"))[0] == 2
    assert env.prj("token", VM, scope=("--project", "pa"))[0] == 0


def test_a_single_vm_stored_as_a_string_is_that_one_vm(env):
    """`prj prop set shelley.vms NAME` stores a string (ADR-009); it must mean that one VM, not none."""
    env.vms = VM
    code, out, err = env.prj("profiles", "--json")
    assert [v["vm"] for v in json.loads(out)["vms"]] == [VM]
    env.vms = OTHER
    assert env.prj("profiles", "--vm", VM)[0] == 2
