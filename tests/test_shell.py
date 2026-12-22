"""The native shell: strict field set, enums, the slot rule, tool names, composition and the marker."""

import json

import pytest

import prunejuice_shelley
from fake import TOOLS
from prunejuice_shelley import shell, state


def problems(obj, tools=None):
    return shell.problems(obj, tools)


def test_format_is_declared_as_specified():
    (fmt,) = prunejuice_shelley.profile_formats()
    assert (fmt.name, fmt.remote, fmt.takes_effect) == ("shelley-profile", True, "new conversations")
    assert fmt.slot == "system_prompt ({prj:instructions})"
    assert fmt.check(b"{}") == []


def test_prop_spec_declares_shelley_vms_as_a_list():
    spec, key = prunejuice_shelley.property_keys()
    assert (key.key, key.kind, key.list, key.scope) == ("shelley.signing-key", "path", False, "team")
    assert key.check("~/.ssh/prj.pub") is None and key.check("~/.ssh/id_ed25519") and key.check("")
    assert (spec.key, spec.list, spec.scope) == ("shelley.vms", True, "team")
    assert spec.check(["zz-test-vm"]) is None
    assert spec.check(["Bad_Name"]) is not None and spec.check("a b") is not None


def test_strict_field_set():
    out = problems({"bogus": 1, "builtin": False, "project": True, "model": ""})
    assert any(p.startswith("bogus:") for p in out)
    assert any(p.startswith("builtin:") and "read-only" in p for p in out)
    assert any(p.startswith("project:") for p in out)
    assert not any(p.startswith("model") for p in out)


@pytest.mark.parametrize("level", ["off", "minimal", "low", "medium", "high", "xhigh", "max", ""])
def test_thinking_levels_accepted(level):
    assert problems({"thinking_level": level}) == []


def test_thinking_level_enum():
    assert problems({"thinking_level": "extreme"}) and problems({"thinking_level": 3})


def test_tool_override_values_and_types():
    assert problems({"tool_overrides": {"bash": "on", "patch": "off"}}) == []
    assert any("tool_overrides.bash" in p for p in problems({"tool_overrides": {"bash": "yes"}}))
    assert problems({"tool_overrides": ["bash"]})
    assert problems({"compact_nudge_tokens": "9"}) and problems({"compact_nudge_tokens": True})
    assert problems({"tools_default_off": 1}) and problems({"enabled_executable_tools": "x"})
    assert problems({"name": "bad name!"})


def test_tool_names_checked_against_a_tool_list():
    assert problems({"tool_overrides": {"bash": "on"}}, set(TOOLS)) == []
    out = problems({"tool_overrides": {"nonesuch": "on"}}, set(TOOLS))
    assert out == ["tool_overrides.nonesuch: not a tool of this Shelley (Shelley itself accepts it)"]


def test_offline_check_uses_the_cached_tools_and_is_silent_without_a_cache(env):
    data = json.dumps({"tool_overrides": {"nonesuch": "on"}}).encode()
    assert shell.check(data) == []  # nothing cached: nothing to check against
    state.save_tools("zz-test-vm", TOOLS)
    assert state.tools_path("zz-test-vm").parts[-3:] == ("shelley", "zz-test-vm", "tools.json")
    assert shell.check(data) and shell.check(json.dumps({"tool_overrides": {"bash": "on"}}).encode()) == []


def test_slot_rule():
    ok = {"system_prompt": "You are a reviewer.\n{prj:instructions}\nBe brief."}
    assert problems(ok) == []
    assert any("exactly once (it has 0)" in p for p in problems({"system_prompt": "no slot"}))
    assert any(
        "exactly once (it has 2)" in p
        for p in problems({"system_prompt": "{prj:instructions}{prj:instructions}"})
    )
    assert any("only valid in system_prompt" in p for p in problems({"voice_prompt": "{prj:instructions}"}))


def test_check_rejects_non_json_and_non_objects():
    assert shell.check(b"\xff") and shell.check(b"{nope") and shell.check(b"[1]")


def test_escape_go_only_touches_open_braces():
    assert shell.escape_go("a {{b}} {{{c") == 'a {{"{{"}}b}} {{"{{"}}{c'
    assert shell.escape_go("single { and } and }}") == "single { and } and }}"


def test_marker_form_and_roundtrip():
    text = shell.marker("acme", "reviewer", "b" * 64, "v0.2284.9", "838dfc4", "s" * 64)
    assert text == (
        f"{{{{- /* prj:managed team=acme profile=reviewer base={'b' * 64} tag=v0.2284.9 commit=838dfc4 "
        f"src={'s' * 64} */ -}}}}"
    )
    assert shell.marker_of({"system_prompt": text + "rest"}) == {
        "team": "acme", "profile": "reviewer", "base": "b" * 64, "tag": "v0.2284.9", "commit": "838dfc4",
        "src": "s" * 64,
    }  # fmt: skip
    assert shell.marker_of({"system_prompt": "no marker"}) is None


def test_compose_on_default_and_custom():
    head = shell.marker("t", "p", "b", "tg", "cm", "s")
    got = shell.compose(
        team="t",
        profile="p",
        instructions="x {{y}}",
        default="DEFAULT\n\n",
        base="b",
        tag="tg",
        commit="cm",
        src="s",
        custom=None,
    )
    assert got == head + 'DEFAULT\n\nx {{"{{"}}y}}'
    custom = shell.compose(
        team="t",
        profile="p",
        instructions="x",
        default=None,
        base="none",
        src="s",
        custom=("A", "B"),
    )
    assert custom == shell.marker("t", "p", "none", "none", "none", "s") + "AxB"


def test_managed_hash_covers_only_the_keys_prj_sets():
    live = {"name": "n", "voice_prompt": "a", "model": "m"}
    base = shell.managed_sha256(live, {"name", "model"})
    assert shell.managed_sha256({**live, "voice_prompt": "changed in the UI"}, {"name", "model"}) == base
    assert shell.managed_sha256({**live, "model": "other"}, {"name", "model"}) != base


def test_full_body_overlays_and_drops_read_only():
    live = {k: "L" for k in shell.WRITABLE} | {
        "builtin": False,
        "default": False,
        "user_edited": True,
        "project": False,
    }
    body = shell.full_body(live, {"model": "M"})
    assert set(body) == set(shell.WRITABLE) and body["model"] == "M" and body["voice_prompt"] == "L"


def bound(text):
    values = {"{prj:a}": "va", "{prj:lb}": "{", "{prj:brace}": "x{{y", "{prj:empty}": ""}
    return shell.bind_go(values.__getitem__, text)


def test_bind_go_escapes_each_value_and_leaves_the_authors_text_alone():
    assert bound("cwd={{.WorkingDirectory}} a={prj:a}") == "cwd={{.WorkingDirectory}} a=va"
    assert bound("v={prj:brace}") == 'v=x{{"{{"}}y'
    assert bound("{{if .X}}{prj:a}{{end}}") == "{{if .X}}va{{end}}"
    assert bound("no placeholders") == "no placeholders"


@pytest.mark.parametrize(
    "text",
    [
        "{prj:lb}{prj:lb}",
        "x{prj:lb}{y",
        "{{prj:lb}}",
        "{prj:lb}{prj:lb}{prj:lb}",
        "a{prj:lb}",
        "{prj:lb}{{.V}}",
    ],
)
def test_bind_go_never_lets_a_value_open_an_action(text):
    """A bound `{` beside another `{` must not read as `{{`: the result has no opener the author did not write."""
    out = bound(text)
    authored = shell.PLACEHOLDER_RE.sub("", text).count("{{")
    assert out.replace('{{"{"}}', "").replace('{{"{{"}}', "").count("{{") == authored
