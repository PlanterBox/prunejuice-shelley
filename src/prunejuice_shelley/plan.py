"""Plan and write: compare what the team's profiles want with what a VM has, decide per profile, apply.

The plan reads only (GET profiles, tools, the Default template, and the dry-run check). A write re-reads
right before each save, refuses if anything changed since the plan, saves a COMPLETE body (the live object
with the shell overlaid; Shelley's PUT is a full replace), reads back to verify, and only then records the
ledger entry. Ownership is core's `decide()` over the managed hash.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from prunejuice.errors import PrjError

from . import api, core, shell, state
from .api import ApiError, Client

# What an item says. Refusals are action "REFUSE" with the reason; "invalid" is a profile that cannot be
# published at all (a bad shell, a template Shelley would refuse).
CREATE, OK, UPDATE, ADOPT = "create", "ok", "update", "adopt"
MISSING, ORPHAN, DELETE, FORGET = "missing", "orphan", "delete", "forget"
REFUSE, INVALID, ERROR = "REFUSE", "invalid", "error"
CHANGED = "changed-since-plan"
PROTECTED = "protected-target"
DRIFT = "unknown-live-field"
PROTECTED_FLAGS = ("builtin", "default", "project")
MODIFIED, UNOWNED, RENAMED = "modified-target", "unowned-target", "renamed-target"


@dataclass
class Options:
    write: bool = False
    adopt: bool = False
    force: bool = False
    prune: bool = False


@dataclass
class Prepared:
    """A profile of the team, readied once for every VM: bound shell, instructions, source digest."""

    profile: str
    name: str = ""
    fields: dict = field(default_factory=dict)  # the bound shell, minus system_prompt and name
    custom: tuple[str, str] | None = None  # bound text before and after `{prj:instructions}`
    instructions: str = ""
    src: str = ""
    problems: list[str] = field(default_factory=list)
    protected: bool = False  # the Shelley name is a built-in's
    variables: list = field(default_factory=list)
    deps: str = "raw"  # core's ProfileView.deps
    overrides: set[str] = field(default_factory=set)  # tool names the shell mentions


@dataclass
class Item:
    vm: str
    profile: str
    name: str
    action: str
    reason: str = ""
    detail: str = ""
    check_bytes: int = 0  # the composed prompt, sent to the remote dry run
    body_bytes: int = 0  # the full body a save would send (0: nothing is saved)
    variables: list = field(default_factory=list)  # names of the variables bound; never values
    # internals, never printed
    desired: dict | None = field(default=None, repr=False)  # the fields prj sets (incl. name, system_prompt)
    desired_hash: str = field(default="", repr=False)
    src: str = field(default="", repr=False)
    deps: str = field(default="raw", repr=False)
    observed_full: str | None = field(default=None, repr=False)  # canonical writable fields at plan time
    entry: object = field(default=None, repr=False)
    observed_hash: str | None = field(default=None, repr=False)  # live managed hash over the entry's fields
    change: str = ""  # for an update: "content", "base" (Shelley upgraded) or "both"

    def label(self) -> str:
        if self.action == REFUSE:
            return f"{REFUSE} {self.reason}" + (f" {self.detail}" if self.reason == DRIFT else "")
        return f"{self.action} ({self.reason})" if self.reason else self.action

    def public(self) -> dict:
        out = {"profile": self.profile, "name": self.name, "action": self.action}
        if self.reason:
            out["reason"] = self.reason
        if self.change:
            out["change"] = self.change
        if self.detail:
            out["detail"] = self.detail
        if self.check_bytes:
            out["dry_run"] = True
            out["check_bytes"] = self.check_bytes
        if self.body_bytes:
            out["body_bytes"] = self.body_bytes
        if self.variables:
            out["variables"] = self.variables
        return out


@dataclass
class VmReport:
    vm: str
    items: list[Item] = field(default_factory=list)
    error: str = ""
    target: str = ""  # where the requests go (host), for the plan's account of what leaves


def _secret_problem(strings) -> str | None:
    """A reason only (never a value or a key) when any string looks like a secret."""
    if reasons := core.scan_secrets(list(strings)):
        return f"profile-looks-secret: {len(reasons)} value(s) {reasons[0]}; nothing was sent"
    return None


# --- preparing the team's profiles (independent of the VM) --------------------------------------------


def _bind_value(view, value):
    if isinstance(value, str):
        return view.bind(value)
    if isinstance(value, list):
        return [_bind_value(view, v) for v in value]
    if isinstance(value, dict):
        return {k: _bind_value(view, v) for k, v in value.items()}
    return value


def prepare(view) -> Prepared:
    out = _prepare(view)
    if out.problems:
        out.name = view.name  # a refused profile never echoes a name taken from its (bound) shell
    return out


def _prepare(view) -> Prepared:
    """Ready one core `ProfileView`: parse and check its shell, bind every string value."""
    out = Prepared(profile=view.name, name=view.name)
    if not view.ok:
        out.problems = [view.problem]
        return out
    parsed, bad = shell.parse(view.shell)
    if parsed is not None and (why := _secret_problem(shell.walk(parsed, keys=True))):
        out.problems = [why]  # before any diagnostic that could echo a key or a value
        return out
    bad = bad or (shell.problems(parsed, bound=False) if parsed is not None else [])
    if bad:
        out.problems = [f"profile-native: {b}" for b in bad]
        return out
    try:
        out.name = view.bind(parsed["name"]) if "name" in parsed else view.name
    except PrjError as exc:
        out.problems = [f"{exc.code}: {exc.message}"]
        return out
    out.protected = out.name in shell.BUILTIN_NAMES
    try:
        out.fields = _bind_value(
            view, {k: v for k, v in parsed.items() if k not in ("system_prompt", "name")}
        )
        if (custom := parsed.get("system_prompt")) is not None:
            before, _, after = custom.partition(shell.SLOT)
            out.custom = (shell.bind_go(view.bind, before), shell.bind_go(view.bind, after))
    except PrjError as exc:  # core's words: a code and a message that never carry a value
        out.problems = [f"{exc.code}: {exc.message}"]
        return out
    if why := _secret_problem(shell.walk({**out.fields, "name": out.name, "custom": out.custom}, keys=True)):
        out.problems = [why]
        return out
    if bad := shell.problems({**out.fields, "name": out.name}):  # enums, name and values: on the BOUND shell
        out.problems = [f"profile-native: {b}" for b in bad]
        return out
    out.instructions = view.instructions
    out.src = view.source_digest
    out.variables = sorted(view.variables or {})
    out.deps = view.deps
    out.overrides = set(out.fields.get("tool_overrides", {}))
    return out


# --- planning one VM ----------------------------------------------------------------------------------


def unknown_fields(live: dict | None) -> list[str]:
    """Live fields this plugin does not know (Shelley schema drift): a full replace would drop them."""
    known = set(shell.WRITABLE) | set(shell.READ_ONLY)
    return sorted(k for k in live if k not in known) if live is not None else []


def protected(live: dict | None) -> bool:
    """A built-in, the default or a project profile: never saved over, never deleted, whatever the flags."""
    return live is not None and any(live.get(f) for f in PROTECTED_FLAGS)


def _writable_hash(live: dict) -> str:
    return shell.sha256(shell.canonical({k: live.get(k) for k in shell.WRITABLE}))


def _keys(prepared: Prepared) -> set[str]:
    return set(prepared.fields) | {"name", "system_prompt"}


def _protected_text(live) -> str:
    flags = ", ".join(f for f in PROTECTED_FLAGS if live.get(f))
    return (
        f"a protected Shelley profile ({flags}); prj never saves over or deletes it, with or without --force"
    )


def _protected(vm: str, profile: str, name: str, what: str) -> Item:
    return Item(vm, profile, name, REFUSE, PROTECTED, f"{name} is {what}; prj never touches it")


def _invalid(vm: str, p: Prepared, why: str) -> Item:
    return Item(vm, p.profile, p.name, INVALID, why[:300])


def plan_vm(ctx, vm: str, client: Client, prepared: list[Prepared], opts: Options) -> VmReport:
    report = VmReport(vm)
    live = client.profiles()
    by_name = {p["name"]: p for p in live}
    tools = set(client.tools())
    state.save_tools(vm, sorted(tools))
    default = (
        client.default_template() if any(p.custom is None and not p.problems for p in prepared) else None
    )
    base = shell.sha256(default) if default is not None else "none"
    build = client.version() if default is not None else {"tag": "none", "commit": "none"}
    entries = {e.profile: e for e in core.entries(ctx, vm)}
    markers = {n: m for n, p in by_name.items() if (m := shell.marker_of(p))}

    seen_names: dict[str, str] = {}
    desired_profiles: set[str] = set()
    for p in prepared:
        desired_profiles.add(p.profile)
        if p.problems:
            report.items.append(_invalid(vm, p, "; ".join(p.problems)))
            continue
        if p.name in seen_names:
            report.items.append(_invalid(vm, p, f"{p.name} is also the Shelley name of {seen_names[p.name]}"))
            continue
        seen_names[p.name] = p.profile
        if p.protected:
            report.items.append(_protected(vm, p.profile, p.name, "a built-in Shelley profile"))
            continue
        if unknown := sorted(p.overrides - tools):
            why = f"tool_overrides names a tool this Shelley lacks: {', '.join(unknown)}"
            report.items.append(_invalid(vm, p, why))
            continue
        prompt = shell.compose(
            team=ctx.team,
            profile=p.profile,
            instructions=p.instructions,
            default=default,
            base=base if p.custom is None else "none",
            tag=build["tag"] if p.custom is None else "none",
            commit=build["commit"] if p.custom is None else "none",
            src=p.src,
            custom=p.custom,
        )
        desired = {**p.fields, "name": p.name, "system_prompt": prompt}
        live_now = by_name.get(p.name)
        # What a create would send is the desired fields over the settings inherited from Default: scan that
        # whole body (and for an existing profile the desired fields) BEFORE the dry run carries any of it.
        scanned = (
            shell.full_body(shell.inherited(template_of(by_name)), desired) if live_now is None else desired
        )
        if why := _secret_problem(shell.scannable(scanned)):
            report.items.append(_invalid(vm, p, why))
            continue
        sent = len(api.encode({"template": prompt}))  # the serialized dry-run request
        if (error := client.check_template(prompt)) is not None:
            where = "at " if error.startswith("line ") else ""
            refused = _invalid(vm, p, f"Shelley's dry run refuses the composed prompt {where}{error}")
            refused.check_bytes, refused.variables = sent, p.variables  # what WAS sent, though refused
            report.items.append(refused)
            continue
        item = Item(
            vm,
            p.profile,
            p.name,
            "",
            check_bytes=sent,
            variables=p.variables,
            deps=p.deps,
            desired=desired,
            desired_hash=shell.managed_sha256(desired, _keys(p)),
            src=p.src,
        )
        _decide_item(ctx, item, p, by_name, markers, entries.get(p.profile), (base, build), opts)
        _absorb_upgrade(ctx, item, p, by_name.get(p.name), default, base, build)
        if item.action == UPDATE and (
            why := _secret_problem(shell.scannable(shell.full_body(by_name.get(p.name), item.desired)))
        ):  # an update re-sends the live unmanaged fields too: refuse in the plan, not only at the write
            item.action, item.reason, item.detail = INVALID, why, ""
        if item.action in (CREATE, MISSING, UPDATE):
            template = template_of(by_name)
            live = by_name.get(p.name)
            start = live if live is not None else shell.inherited(template)
            item.body_bytes = len(api.encode(shell.full_body(start, item.desired)))
            if live is None:  # a create: settings the shell does not set come from Default, unmanaged
                item.detail = COPIED if template is not None else NO_DEFAULT
        report.items.append(item)

    for profile, entry in sorted(entries.items()):
        if profile not in desired_profiles:
            report.items.append(_orphan(ctx, vm, entry, by_name, opts))
    return report


def _renamed_elsewhere(ctx, p: Prepared, markers: dict) -> str | None:
    for other, m in markers.items():
        if other != p.name and m["team"] == ctx.team and m["profile"] == p.profile:
            return other
    return None


def _decide_item(
    ctx, item: Item, p: Prepared, by_name: dict, markers: dict, entry, current: tuple, opts: Options
) -> None:
    observed = by_name.get(p.name)
    if protected(observed):
        item.action, item.reason, item.detail = REFUSE, PROTECTED, _protected_text(observed)
        return
    if unknown := unknown_fields(observed):
        item.action, item.reason, item.detail = REFUSE, DRIFT, ", ".join(unknown)
        return
    keys = _keys(p)
    # An entry's hash covers the fields prj set THEN: compare the live object over those, so a shell that
    # gained a field is an update, not a modification. Without the record, the current fields are used.
    then = set(entry.managed_fields or keys) if entry else keys
    observed_hash = shell.managed_sha256(observed, then) if observed is not None else None
    item.entry, item.observed_hash = entry, observed_hash
    item.observed_full = _writable_hash(observed) if observed is not None else None
    other = _renamed_elsewhere(ctx, p, markers) if observed is None else None
    d = core.decide(
        item.desired_hash,
        entry,
        observed_hash,
        renamed=other is not None,
        adopt=opts.adopt,
        force=opts.force and other is None,  # never a twin: --force does not start over past a rename
    )
    if d.refused:
        item.action, item.reason, item.detail = REFUSE, d.code, d.text
        if d.code == RENAMED:
            item.detail = f"found under the name {other!r}; rename it back or delete it, then run again"
    elif d.action == "create":
        item.action = CREATE
        if other is not None:
            item.reason = f"forced; {other!r} stays"
    elif d.action == "missing":
        item.action, item.reason = MISSING, "recreated on write"
    elif d.action == "adopt":
        item.action, item.reason = ADOPT, "identical content"
    elif d.action == "update":
        item.action = UPDATE
        if entry is None or observed_hash != entry.managed_sha256:
            item.reason = "forced takeover"
        elif p.custom is None:
            item.change, item.reason = _classify(shell.marker_of(observed), p.src, *current)
    elif d.action == "ok":
        if entry is not None and entry.managed_sha256 == item.desired_hash:
            item.action = OK
        else:  # `--force` over content that already equals the desired one: record it
            item.action, item.reason = ADOPT, "identical content"
    else:  # pragma: no cover - decide never answers anything else for a desired profile
        item.action, item.reason = INVALID, f"unexpected decision {d.action}"


def _absorb_upgrade(ctx, item: Item, p: Prepared, observed, default, base: str, build: dict) -> None:
    """A Shelley upgrade whose Default digest is unchanged is not an update (no re-PUT per release).
    The marker keeps the tag and commit of the last write; when the plan's only difference is that tag, the
    desired prompt is rebuilt with the recorded one and, if that equals what prj wrote, the item is `ok`."""
    marker = shell.marker_of(observed) if observed is not None else None
    if (
        item.action != UPDATE
        or p.custom is not None
        or marker is None
        or marker["base"] != base
        or marker["src"] != p.src
        or marker["tag"] == build["tag"]
        or item.entry is None
        or item.observed_hash != item.entry.managed_sha256  # only an untouched profile may skip the write
    ):
        return
    prompt = shell.compose(
        team=ctx.team,
        profile=p.profile,
        instructions=p.instructions,
        default=default,
        base=base,
        tag=marker["tag"],
        commit=marker["commit"],
        src=p.src,
        custom=None,
    )
    desired = {**item.desired, "system_prompt": prompt}
    if shell.managed_sha256(desired, set(desired)) != item.entry.managed_sha256:
        return
    item.action, item.desired = OK, desired  # check_bytes stays: what the dry run was actually sent
    item.desired_hash = item.entry.managed_sha256
    item.reason = f"Shelley {build['tag']}; recorded {marker['tag']}"
    item.change = ""


def _classify(marker: dict | None, src: str, base: str, build: dict) -> tuple[str, str]:
    """(change, reason) of an update of a composed profile: did our content change, did Shelley's build?"""
    if marker is None:
        return "", ""
    upgraded = marker["base"] != base  # a new tag over the same Default is not a change
    content = marker["src"] != src
    if not upgraded:
        return "content", ""
    old = marker["tag"] if marker["tag"] not in ("none", "unknown") else "an earlier build"
    if marker["tag"] == build["tag"]:
        note = f"Shelley's Default changed on {build['tag']}"
    else:
        note = f"Shelley upgraded {old} \u2192 {build['tag']}"
    return ("both", f"content changed; {note}") if content else ("base", note)


def _orphan(ctx, vm: str, entry, by_name: dict, opts: Options) -> Item:
    observed = by_name.get(entry.name)
    item = Item(vm, entry.profile, entry.name, ORPHAN, "nothing in the catalog wants it", entry=entry)
    if observed is None:
        item.action, item.reason = FORGET, "already gone from the VM; the ledger entry is dropped on --prune"
        return item
    if protected(observed):
        item.action, item.reason, item.detail = REFUSE, PROTECTED, _protected_text(observed)
        return item
    item.observed_full = _writable_hash(observed)
    fields = entry.managed_fields or None
    # Without the record of the fields prj set the hash cannot be re-derived: it reads as modified.
    observed_hash = shell.managed_sha256(observed, fields) if fields is not None else "unverifiable"
    d = core.decide(None, entry, observed_hash, prune=opts.prune, force=opts.force)
    if d.refused:
        item.action, item.reason, item.detail = REFUSE, d.code, d.text
    elif d.action == "prune":
        item.action, item.reason = DELETE, "orphan"
    return item


# --- writing ------------------------------------------------------------------------------------------


def write_vm(ctx, client: Client, report: VmReport, opts: Options) -> None:
    """Apply the items of a plan, in order. Each save is preceded by its own re-GET."""
    for item in report.items:
        try:
            if item.action in (CREATE, MISSING, UPDATE, ADOPT):
                _save(ctx, client, item)
            elif item.action in (DELETE, FORGET) and opts.prune:
                _prune(ctx, client, item)
        except ApiError as exc:
            item.action, item.reason, item.detail = ERROR, "api", str(exc)


def template_of(by_name: dict) -> dict | None:
    """The profile a create inherits settings from: the one called Default, else whichever is the default."""
    if "Default" in by_name:
        return by_name["Default"]
    return next((p for p in by_name.values() if p.get("default")), None)


COPIED = "other settings copied from Default"
NO_DEFAULT = "no Default profile found: other settings start at Shelley's zero values"


def _live_by_name(client: Client) -> dict[str, dict]:
    return {p["name"]: p for p in client.profiles()}


def _refuse(item: Item, reason: str, detail: str = "") -> None:
    item.action, item.reason, item.detail = REFUSE, reason, detail


def _save(ctx, client: Client, item: Item) -> None:
    fresh = _live_by_name(client)
    current = fresh.get(item.name)
    if protected(current):
        _refuse(item, PROTECTED, _protected_text(current))
        return
    if current is None and (twin := _twin(ctx, item, fresh)) is not None:
        _refuse(item, RENAMED, f"found under the name {twin!r}; rename it back or delete it, then run again")
        return
    if unknown := unknown_fields(current):
        _refuse(item, DRIFT, ", ".join(unknown))
        return
    if (_writable_hash(current) if current is not None else None) != item.observed_full:
        _refuse(item, CHANGED, "the profile changed between the plan and the write; nothing was written")
        return
    if item.action == ADOPT:
        _record(ctx, item, current)
        return
    # A create starts from the live Default's settings (not Shelley's zero values); they are not managed.
    body = shell.full_body(
        current if current is not None else shell.inherited(template_of(fresh)), item.desired
    )
    if reasons := core.scan_secrets(shell.scannable(body)):
        item.action, item.reason = INVALID, f"profile-looks-secret: {len(reasons)} value(s) {reasons[0]}"
        item.detail = "nothing was sent"
        return
    if current is None:
        try:
            client.create(body)
        except ApiError as exc:
            if exc.status != 409:
                raise
            _replan_after_conflict(client, item)
            return
    else:
        client.update(item.name, body)
    after = _live_by_name(client).get(item.name)
    differs = sorted(k for k in body if after is None or after.get(k) != body[k])
    if after is None or differs or shell.managed_sha256(after, set(item.desired)) != item.desired_hash:
        item.action, item.reason = ERROR, "verify"
        item.detail = "the saved profile does not read back as sent" + (
            f": {', '.join(differs)}" if differs else ""
        )
        return
    _record(ctx, item, after)
    if item.action == MISSING:
        item.action = CREATE


def _twin(ctx, item: Item, fresh: dict) -> str | None:
    """A profile under ANOTHER name whose marker says it is this one (checked on the pre-write re-GET)."""
    for name, live in fresh.items():
        m = shell.marker_of(live)
        if name != item.name and m and m["team"] == ctx.team and m["profile"] == item.profile:
            return name
    return None


def _record(ctx, item: Item, observed: dict) -> None:
    keys = set(item.desired)
    core.record(
        ctx,
        target=item.vm,
        profile=item.profile,
        name=item.name,
        managed_sha256=shell.managed_sha256(observed, keys),
        managed_fields=keys,
        source_digest=item.src,
        deps=item.deps,
    )


def _replan_after_conflict(client: Client, item: Item) -> None:
    """A POST answered 409: someone created the name since the plan. Re-plan this item: it is now unowned."""
    now = _live_by_name(client).get(item.name)
    observed_hash = shell.managed_sha256(now, set(item.desired)) if now is not None else None
    d = core.decide(item.desired_hash, item.entry, observed_hash)
    _refuse(item, d.code if d.refused else UNOWNED, "created by someone else since the plan")


def _prune(ctx, client: Client, item: Item) -> None:
    entry = item.entry
    observed = _live_by_name(client).get(item.name)
    if observed is None:
        core.forget(ctx, entry)
        item.action, item.reason = FORGET, "already gone; the ledger entry is dropped"
        return
    if protected(observed):
        _refuse(item, PROTECTED, _protected_text(observed))
        return
    if _writable_hash(observed) != item.observed_full:
        _refuse(item, CHANGED, "the profile changed between the plan and the delete; nothing was deleted")
        return
    client.delete(item.name)
    core.forget(ctx, entry)
    item.action, item.reason = DELETE, "deleted"
