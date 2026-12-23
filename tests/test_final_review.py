"""Final review: offline diagnostics never echo a secret-shaped key; the dry-run count is preserved; the core API
is checked in full before any remote operation."""

import json

import pytest

from conftest import KEY, SHELL
from fake import VM
from prunejuice_shelley import core, shell

SECRET = "ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"
ESC_KEY = "gh\\u0070_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"  # decodes to the secret; the source text hides it


# --- 1. keys are scanned before any offline diagnostic ------------------------------------------------------------


def jkey(template):
    """A shell source with the escaped secret-shaped key placed verbatim (a \\u escape stays an escape)."""
    return template.replace("KEY", ESC_KEY)


@pytest.mark.parametrize(
    "raw",
    [
        jkey('{"KEY": 1}'),  # an unknown field named like a secret
        jkey('{"tool_overrides": {"KEY": "on"}}'),  # a tool name
        jkey('{"tool_overrides": {"KEY": "maybe"}}'),  # a bad value under a secret-shaped tool name
        jkey('{"KEY": {"nested": "x"}}'),
    ],
)
def test_the_offline_check_reports_a_secret_shaped_key_by_reason_only(raw):
    problems = shell.check(raw.encode())
    assert problems and all(SECRET not in p for p in problems)
    assert problems[0].startswith("profile-looks-secret:") and "key" not in problems[0].split(":")[0]


def test_prj_validate_json_never_carries_a_decoded_key(env, capsys):
    from prunejuice.cli import main

    env.add("reviewer", raw=jkey('{"KEY": 1}').encode())
    env.write_catalog()
    capsys.readouterr()
    main(["--catalog", str(env.catalog), "validate", "--json"])
    out = capsys.readouterr()
    findings = json.loads(out.out)
    assert SECRET not in out.out + out.err
    assert [f for f in findings if f["code"] in ("profile-native", "profile-looks-secret")], findings


def test_a_clean_shell_is_unaffected_by_the_key_scan():
    assert shell.check(json.dumps(SHELL).encode()) == []
    assert shell.check(json.dumps({"bogus": 1}).encode()) == [
        "bogus: not a Shelley profile field (unknown fields are a 400)"
    ]


# --- 2. the dry-run byte count is the one that was sent ------------------------------------------------------------


def test_a_tag_only_upgrade_keeps_the_real_dry_run_byte_count(env):
    env.run("--write")
    env.fake.version = {
        **env.fake.version,
        "tag": "v0.2291.5-a-much-longer-tag-than-before",
        "commit": "bbbbbbb" + "0" * 33,
    }
    code, item = env.one()
    assert item["action"] == "ok" and item["reason"].startswith("Shelley v0.2291.5")
    sent = [body for m, p, body in env.fake.log if p == "/api/system-prompt/check"][-1]
    assert item["check_bytes"] == len(json.dumps(sent, ensure_ascii=False).encode())
    assert "a-much-longer-tag" in sent["template"], "the request carried the CURRENT tag"


# --- 3. the full core API is checked before any remote operation ---------------------------------------------------


class OldLedger:
    """A ledger whose `record` lacks `deps`."""

    @staticmethod
    def record(
        ctx, *, format, target, profile, name, managed_sha256, source_digest, ref="", managed_fields=()
    ):
        raise AssertionError("must not be reached")


class NoFieldsLedger:
    @staticmethod
    def record(ctx, *, format, target, profile, name, managed_sha256, source_digest, ref="", deps="raw"):
        raise AssertionError("must not be reached")


@pytest.mark.parametrize("ledger", [OldLedger, NoFieldsLedger])
@pytest.mark.parametrize("action", ["profiles", "status"])
def test_an_incomplete_core_api_is_refused_before_any_credential_or_request(env, monkeypatch, ledger, action):
    monkeypatch.setattr(core, "ledger", ledger)
    env.properties["shelley.signing-key"] = KEY
    code, out, err = env.prj(action, "--write") if action == "profiles" else env.prj(action)
    assert code != 0 and "prunejuice d05ed53 or later required" in out + err
    assert env.fake.requests == [] and env.proc_calls == [] and env.signed == []


def test_a_format_without_strings_is_an_incomplete_core(env, monkeypatch):
    monkeypatch.setattr(core, "Format", type("Format", (), {"__dataclass_fields__": {}}))
    code, out, err = env.prj("profiles")
    assert code != 0 and "d05ed53 or later required" in out + err and env.fake.requests == []


@pytest.mark.parametrize("missing", ["decide", "profile_set", "scan_secrets", "Observed"])
def test_every_required_core_name_is_checked(env, monkeypatch, missing):
    if missing == "scan_secrets":
        monkeypatch.setattr(core, "_plugins", type("P", (), {})())
    else:
        monkeypatch.setattr(core, "_" + missing if missing in ("decide", "profile_set") else missing, None)
    code, out, err = env.prj("profiles")
    assert code != 0 and "d05ed53 or later required" in out + err and env.fake.requests == []


def test_the_installed_core_passes_the_check_and_publishing_does_not_depend_on_a_narrowed_manager(
    env, monkeypatch
):
    assert core.require() is None
    monkeypatch.delenv("PRJ_LOAD_PLUGINS", raising=False)
    assert env.run("--write")[0] == 0 and VM in env.fake.requests[0][1] + VM


# --- /api/tools is exactly {"tools": [{"name", "summary", "default_on"}]} ------------------------------------------


@pytest.mark.parametrize(
    "body",
    [
        [{"name": "bash"}],  # a bare list (the shape we used to guess at)
        {"tools": ["bash"]},  # names only
        {"tools": [{"summary": "x"}]},  # no name
        {"tools": [{"name": 3}]},
        {"tools": [{"name": "bash", "default_on": "yes"}]},
        {"tools": [{"name": "bash", "extra": 1}]},
        {"tools": [], "more": 1},  # an extra top-level key
        {"items": [{"name": "bash"}]},
        "bash",
    ],
)
def test_any_other_tools_shape_is_a_clear_refusal(env, body):
    import httpx

    env.fake.faults.append(lambda m, p: httpx.Response(200, json=body) if p == "/api/tools" else None)
    code, out, err = env.prj("profiles", "--write")
    assert code == 3 and "tools: unexpected shape" in out + err and env.fake.writes == []


def test_the_documented_shape_is_accepted_and_cached(env):
    from prunejuice_shelley import state

    assert env.run("--write")[0] == 0
    assert state.load_tools(VM) == set(__import__("fake").TOOLS)
