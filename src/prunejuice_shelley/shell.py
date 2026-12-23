"""The `shelley-profile` native shell: parse, strict check, compose the system prompt, managed projection.

A shell is a Shelley profile JSON object without the read-only fields (`builtin`, `default`, `user_edited`,
`project`). Shelley's decoder is strict (an unknown field is a 400), so the field set here is closed.
`system_prompt` is either absent (the plugin composes marker + live Default + instructions) or a custom
persona template that contains `{prj:instructions}` exactly once.
"""

from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Mapping

SLOT = "{prj:instructions}"
THINKING = ("off", "minimal", "low", "medium", "high", "xhigh", "max")
READ_ONLY = ("builtin", "default", "user_edited", "project")
# Every field Shelley accepts when saving a profile, in the order GET returns them.
WRITABLE = (
    "name",
    "model",
    "thinking_level",
    "tool_overrides",
    "tools_default_off",
    "enabled_executable_tools",
    "system_prompt",
    "compact_nudge_tokens",
    "idle_compaction_minutes",
    "idle_compaction_prompt",
    "cache_keep_warm_minutes",
    "disable_notifications",
    "voice_prompt",
)
_STR = {"name", "model", "system_prompt", "idle_compaction_prompt", "voice_prompt"}
_INT = {"compact_nudge_tokens", "idle_compaction_minutes", "cache_keep_warm_minutes"}
_BOOL = {"tools_default_off", "disable_notifications"}
NAME_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,63}")
BUILTIN_NAMES = ("Default", "Assistant")
MARKER_RE = re.compile(
    r"\{\{-\s*/\*\s*prj:managed team=(?P<team>\S+) profile=(?P<profile>\S+) "
    r"base=(?P<base>\S+) tag=(?P<tag>\S+) commit=(?P<commit>\S+) src=(?P<src>\S+)\s*\*/\s*-\}\}"
)


def sha256(text: str | bytes) -> str:
    return hashlib.sha256(text.encode() if isinstance(text, str) else text).hexdigest()


def canonical(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def parse(data: bytes) -> tuple[dict | None, list[str]]:
    """(the shell object, problems). Problems are plain text and name fields, never shell values."""
    try:
        shell = json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError):
        return None, ["the shell is not valid UTF-8 JSON"]
    if not isinstance(shell, dict):
        return None, ["the shell must be a JSON object"]
    return shell, []


def problems(shell: Mapping, known_tools: set[str] | None = None, *, bound: bool = True) -> list[str]:
    """Offline problems with a parsed shell: field set, types, enums, the slot rule, tool names.

    With `bound=False` the shell still has `{prj:...}` placeholders: the structural checks run on the raw
    values, and a name, enum or on|off value that holds a placeholder waits for the BOUND check."""
    out: list[str] = []

    def later(value) -> bool:
        return not bound and isinstance(value, str) and "{prj:" in value

    for key in shell:
        if key in READ_ONLY:
            out.append(f"{key}: read-only in Shelley (saving it is a 400); remove it")
        elif key not in WRITABLE:
            out.append(f"{key}: not a Shelley profile field (unknown fields are a 400)")
    for key in sorted(k for k in shell if k in WRITABLE):
        value = shell[key]
        if key in _STR and not isinstance(value, str):
            out.append(f"{key}: must be a string")
        elif key in _INT and (type(value) is not int or value < 0):
            out.append(f"{key}: must be a non-negative integer")
        elif key in _BOOL and type(value) is not bool:
            out.append(f"{key}: must be true or false")
    name = shell.get("name")
    if isinstance(name, str) and not later(name) and not NAME_RE.fullmatch(name):
        out.append("name: must be 1-64 characters of letters, digits, '.', '_' or '-'")
    level = shell.get("thinking_level")
    if isinstance(level, str) and level and not later(level) and level not in THINKING:
        out.append(f"thinking_level: must be one of {', '.join(THINKING)} (or empty)")
    elif "thinking_level" in shell and not isinstance(level, str):
        out.append("thinking_level: must be a string")
    overrides = shell.get("tool_overrides")
    if "tool_overrides" in shell:
        if not isinstance(overrides, dict):
            out.append("tool_overrides: must be an object of tool name to on|off")
        else:
            for tool, setting in sorted(overrides.items()):
                if later(setting):
                    continue
                if setting not in ("on", "off"):
                    out.append(f"tool_overrides.{tool}: must be 'on' or 'off'")
                elif known_tools is not None and tool not in known_tools:
                    out.append(
                        f"tool_overrides.{tool}: not a tool of this Shelley (Shelley itself accepts it)"
                    )
    enabled = shell.get("enabled_executable_tools")
    if "enabled_executable_tools" in shell and not (
        isinstance(enabled, list) and all(isinstance(t, str) for t in enabled)
    ):
        out.append("enabled_executable_tools: must be a list of strings")
    prompt = shell.get("system_prompt")
    if isinstance(prompt, str):
        count = prompt.count(SLOT)
        if count != 1:
            out.append(f"system_prompt: must contain {SLOT} exactly once (it has {count}); or omit it")
    for key, value in shell.items():
        if key != "system_prompt" and isinstance(value, str) and SLOT in value:
            out.append(f"{key}: {SLOT} is only valid in system_prompt")
    return out


def escape_go(text: str) -> str:
    """Escape for a Go text/template: a literal `{{` becomes `{{"{{"}}`."""
    return text.replace("{{", '{{"{{"}}')


PLACEHOLDER_RE = re.compile(r"\{prj:[^{}\n]*\}")


def bind_go(bind, text: str) -> str:
    """`text` with each `{prj:...}` bound by `bind` (one placeholder at a time, so no value is ever scanned
    again) and every bound value escaped for a Go template. The literal text between placeholders is the
    author's and passes through, native `{{.Vars}}` included. A value that begins or ends with `{` next to
    another `{` would form an action opener, so the earlier brace is written `{{"{"}}`."""
    out, pos, open_value = "", 0, False  # open_value: `out` ends in a `{` that came from a value
    for match in PLACEHOLDER_RE.finditer(text):
        literal = text[pos : match.start()]
        if open_value and literal.startswith("{"):
            out = out[:-1] + '{{"{"}}'
        out += literal
        value = escape_go(bind(match.group()))
        if value.startswith("{") and out.endswith("{"):
            out = out[:-1] + '{{"{"}}'
        out += value
        open_value = value.endswith("{") and not value.endswith('"{"}}')
        pos = match.end()
    tail = text[pos:]
    if open_value and tail.startswith("{"):
        out = out[:-1] + '{{"{"}}'
    return out + tail


def marker(team: str, profile: str, base: str, tag: str, commit: str, src: str) -> str:
    """`base` is the SHA-256 of Shelley's built-in Default; `tag` and `commit` name the build it came from."""
    return (
        f"{{{{- /* prj:managed team={team} profile={profile} base={base} tag={tag} commit={commit} "
        f"src={src} */ -}}}}"
    )


def compose(
    *,
    team: str,
    profile: str,
    instructions: str,
    default: str | None,
    base: str,
    tag: str = "none",
    commit: str = "none",
    src: str,
    custom: tuple[str, str] | None,
) -> str:
    """The system prompt to save.

    No custom template: marker + live Default + one blank line + escaped instructions. A custom template
    (already bound, as the text before and after `{prj:instructions}`): marker + before + the escaped
    instructions + after.
    """
    head = marker(team, profile, base, tag, commit, src)
    escaped = escape_go(instructions)
    if custom is None:
        assert default is not None
        return f"{head}{default.rstrip(chr(10))}\n\n{escaped}"
    return f"{head}{custom[0]}{escaped}{custom[1]}"


def projection(profile: Mapping, keys) -> dict:
    return {k: profile.get(k) for k in sorted(keys)}


def managed_sha256(profile: Mapping, keys) -> str:
    """SHA-256 of the canonical JSON of the writable fields prj sets (the others are outside the hash)."""
    return sha256(canonical(projection(profile, keys)))


def full_body(live: Mapping | None, fields: Mapping) -> dict:
    """The complete body for a save: the live object's writable fields with the shell's fields overlaid.
    PUT is a full replace, so every field must be present; read-only fields are never sent."""
    body = {k: live[k] for k in WRITABLE if live is not None and k in live}
    body.update(fields)
    return body


INHERIT_SKIP = ("name", "system_prompt")  # prj composes these; everything else a create may inherit


def inherited(default: Mapping | None) -> dict:
    """The writable settings a NEW profile starts from: the live Default's, except the name and the prompt.
    (A POST that omits a field makes Shelley store its zero value: keep-warm and compaction would be off.)"""
    if default is None:
        return {}
    return {k: default[k] for k in WRITABLE if k in default and k not in INHERIT_SKIP}


def marker_of(live: Mapping) -> dict | None:
    prompt = live.get("system_prompt")
    match = MARKER_RE.search(prompt) if isinstance(prompt, str) else None
    return match.groupdict() if match else None


def check(data: bytes, known_tools: set[str] | None = None) -> list[str]:
    """The offline `check` a `Format` declares: bytes in, problems out."""
    shell, bad = parse(data)
    if shell is None:
        return bad
    from . import core

    if reasons := core.scan_secrets(list(walk(shell, keys=True))):  # before any diagnostic that names a key
        return [f"profile-looks-secret: {len(reasons)} key or value looks like a secret ({reasons[0]})"]
    return problems(shell, known_tools if known_tools is not None else cached_tools(), bound=False)


def walk(value, keys: bool = False):
    """Every string in a parsed JSON value (and, with `keys`, every object key)."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, list):
        for item in value:
            yield from walk(item, keys)
    elif isinstance(value, dict):
        for key, item in value.items():
            if keys:
                yield key
            yield from walk(item, keys)


# The marker prj itself writes, strictly shaped: the two digests are exactly 64 lowercase hex digits.
LEADING_MARKER_RE = re.compile(
    r"\A(?P<head>\{\{- /\* prj:managed team=[a-z0-9-]+ profile=[a-z0-9-]+ base=)(?P<base>[0-9a-f]{64}|none)"
    r"(?P<mid> tag=[A-Za-z0-9._-]+ commit=[A-Za-z0-9._-]+ src=)(?P<src>[0-9a-f]{64})(?P<tail> \*/ -\}\})"
)


def scannable(body: dict) -> list[str]:
    """Every string of a body about to be sent, for the secret scan. Exactly one thing is left out: the two
    64-digit hex digests (`base`, `src`) of the strictly shaped marker at the very START of `system_prompt`,
    which are hex by design. The rest of the marker, and any other text (a second marker, a marker-shaped
    line in the instructions, hex anywhere else), is scanned like everything else."""
    prompt = body.get("system_prompt")
    if not isinstance(prompt, str):
        return list(walk(body, keys=True))
    match = LEADING_MARKER_RE.match(prompt)
    if match:
        prompt = match["head"] + match["mid"] + match["tail"] + prompt[match.end() :]
    return list(walk({**body, "system_prompt": prompt}, keys=True))


def strings(data: bytes) -> list[str]:
    """`Format.strings`: every parsed string VALUE of a shell (escapes resolved), for core's secret scan."""
    parsed, _ = parse(data)
    return list(walk(parsed)) if parsed is not None else []


def cached_tools() -> set[str] | None:
    """Tool names from the cached `/api/tools` of every VM, or None when nothing is cached."""
    from . import state

    tools = state.all_cached_tools()
    return tools or None
