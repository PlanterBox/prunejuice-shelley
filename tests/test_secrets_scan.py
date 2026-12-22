"""Secrets are scanned in the PARSED, BOUND values of a shell and in the composed prompt, not its source text."""

import hashlib
import json

import pytest

from conftest import SHELL
from fake import VM
from prunejuice_shelley import core, shell

TOKEN_SHAPE = "ghp_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"
ESCAPED = (
    "gh\\u0070_aB3dE5gH7jK9mN1pQ3sT5vW7yZ9bC1dE3fG5"  # JSON p == "p": the source text has no token shape
)


def jraw(key, value):
    """A one-field shell with `value` placed verbatim (so a \\u escape stays an escape)."""
    return '{"' + key + '": "' + value + '"}'


def test_the_escaped_value_really_hides_the_token_from_the_source_text():
    text = jraw("voice_prompt", ESCAPED)
    assert TOKEN_SHAPE not in text and json.loads(text)["voice_prompt"] == TOKEN_SHAPE


@pytest.mark.parametrize("field", ["voice_prompt", "idle_compaction_prompt", "model"])
def test_a_json_escaped_secret_in_a_shell_value_is_never_published(env, field):
    env.add("reviewer", raw=jraw(field, ESCAPED).encode())
    code, item = env.one("--write", "--force")
    assert code == 4 and item["action"] in ("invalid", "REFUSE")
    assert "secret" in item["reason"] or "secret" in item.get("detail", "")
    assert env.fake.writes == [] and env.fake.checks == [] and env.ledger_files() == []
    assert TOKEN_SHAPE not in json.dumps(item) and ESCAPED not in json.dumps(item)


def test_a_json_escaped_secret_in_a_custom_system_prompt_is_never_published(env):
    prompt = "{prj:instructions}\\n" + ESCAPED
    env.add("reviewer", raw=jraw("system_prompt", prompt).encode())
    code, item = env.one("--write")
    assert code == 4 and env.fake.writes == [] and env.fake.checks == []


def test_a_secret_in_a_tool_override_name_or_nested_value_is_found(env):
    env.add("reviewer", raw=('{"tool_overrides": {"' + ESCAPED + '": "on"}}').encode())
    assert env.one("--write")[0] == 4 and env.fake.writes == []
    assert shell.strings(b'{"a": ["x", {"b": "y"}], "c": 1}') == ["x", "y"]


def test_the_format_declares_strings_and_core_gets_the_parsed_values():
    import prunejuice_shelley

    (fmt,) = prunejuice_shelley.profile_formats()
    assert fmt.strings is not None and fmt.strings((jraw("voice_prompt", ESCAPED)).encode()) == [TOKEN_SHAPE]
    assert fmt.strings(b"not json") == []


def test_the_body_is_scanned_again_right_before_it_is_sent(env):
    """A secret that reached the live object after the plan (a UI edit of an unmanaged field) is not re-sent."""
    env.run("--write")
    env.fake.ui_edit("reviewer", idle_compaction_prompt=TOKEN_SHAPE)  # unmanaged: the overlay would carry it
    env.add("reviewer", SHELL, instructions="New prose.")
    code, item = env.one("--write")
    assert code == 4 and "secret" in (item["reason"] + item.get("detail", ""))
    assert [m for m, _, _ in env.fake.log if m == "PUT"] == []


def test_core_scan_secrets_is_used_and_returns_reasons_not_values():
    assert core.scan_secrets(["fine", TOKEN_SHAPE])
    assert TOKEN_SHAPE not in " ".join(core.scan_secrets([TOKEN_SHAPE]))
    with pytest.raises(TypeError):
        core.scan_secrets([1])
    assert VM


# --- the marker exclusion is narrow --------------------------------------------------------------------------------

HEX = hashlib.sha256(
    b"digest"
).hexdigest()  # 64 hex digits of real entropy: core flags it wherever it is scanned


def mk(base=HEX, src=HEX, tag="v1", commit="abc1234", team="acme", profile="reviewer"):
    return f"{{{{- /* prj:managed team={team} profile={profile} base={base} tag={tag} commit={commit} src={src} */ -}}}}"


def flagged(prompt):
    return bool(core.scan_secrets(shell.scannable({"name": "x", "system_prompt": prompt})))


def test_the_real_marker_digests_are_not_flagged():
    assert core.scan_secrets([HEX])  # the premise: this hex IS flagged on its own
    assert not flagged(mk() + "Default text.\n\nInstructions.")
    assert not flagged(mk(base="none") + "text")


def test_only_the_two_digests_of_the_leading_marker_are_skipped():
    assert [s for s in shell.scannable({"system_prompt": mk() + "x"}) if HEX[:12] in s] == []
    assert any("prj:managed team=acme" in s for s in shell.scannable({"system_prompt": mk() + "x"}))


@pytest.mark.parametrize(
    "prompt",
    [
        "intro " + mk() + " text",  # not at the very start
        mk() + "\n" + mk(),  # a second marker
        mk() + "Instructions with a digest " + HEX,  # hex elsewhere
        mk(src=TOKEN_SHAPE) + "x",  # a secret in the src field
        mk(base="not-hex" + "0" * 57) + "x",  # a non-hex base
        mk(tag=TOKEN_SHAPE) + "x",  # a secret in the tag
        mk(commit=TOKEN_SHAPE) + "x",  # a secret in the commit
        mk(team=TOKEN_SHAPE.lower()) + "x",  # a secret in the team
        mk(base=HEX[:63]) + "x",  # a short digest
        mk().replace("prj:managed", "prj:managed extra=" + HEX) + "x",  # a field the marker does not have
        mk() + " " + TOKEN_SHAPE,  # a secret after a real marker
    ],
)
def test_anything_else_marker_shaped_is_scanned(prompt):
    assert flagged(prompt)


def test_the_published_body_scan_uses_the_same_narrow_rule(env):
    """A marker-shaped line with a digest inside the INSTRUCTIONS is a secret-shaped hex and is refused."""
    env.add("reviewer", instructions="Note the digest " + HEX + " for later.")
    code, item = env.one("--write")
    assert code == 4 and "secret" in (item["reason"] + item.get("detail", "")) and env.fake.writes == []


def test_a_normal_write_still_passes_the_scan_with_its_own_marker(env):
    assert env.run("--write")[0] == 0 and env.live["system_prompt"].startswith("{{- /* prj:managed")
