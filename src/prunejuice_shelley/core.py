"""The adapter to prunejuice core's publisher API (ADR-040 §3, §5): the only module that imports it.

`profile_set` (rendered profiles and their `bind`), `decide`, `Observed`, the ledger (`prunejuice.plugins.
ledger`) and `Format` all live in prunejuice core, from the `agent-profiles` phases A and B. A prunejuice
without them gets a clear refusal instead of an import error, so the plugin still loads (and `prj plugins`
still lists it). Tests stub `profile_set` here when they want a fixed set of views.
"""

from __future__ import annotations

from prunejuice.errors import PrjError

FORMAT = "shelley-profile"
PLUGIN = "shelley"

try:
    from prunejuice import plugins as _plugins
    from prunejuice.plugins import Format, Observed, ledger
    from prunejuice.plugins import decide as _decide
    from prunejuice.plugins import profile_set as _profile_set

    USING_CORE = True
except ImportError:  # an older prunejuice: the profile API is missing
    _plugins = ledger = Observed = _decide = _profile_set = None
    USING_CORE = False
    Format = None  # type: ignore[assignment,misc]


def format_extras(strings) -> dict:
    """`Format.strings` where core knows it (it lets core scan the parsed values of a shell)."""
    fields = getattr(Format, "__dataclass_fields__", {})
    return {"strings": strings} if "strings" in fields else {}


def scan_secrets(values) -> list[str]:
    """One short reason per secret-shaped string (never the string). Core's scanner; a plain fallback if an
    older core lacks it."""
    fn = getattr(_plugins, "scan_secrets", None) if _plugins is not None else None
    if fn is not None:
        return fn(values)
    from prunejuice import invariants

    out = []
    for v in values:
        if not isinstance(v, str):
            raise TypeError("scan_secrets takes strings")
        if why := invariants.secret_shape(v) or next(
            filter(None, map(invariants.secret_shape, v.split())), None
        ):
            out.append(why)
    return out


def _need() -> None:
    if not USING_CORE:
        raise PrjError(
            "shelley-core-missing",
            "this prunejuice has no profile API yet (ADR-040 phases A-B); upgrade prunejuice first",
            exit=1,
        )


def profile_set(ctx, format_name: str = FORMAT):
    """This team's `ProfileView`s whose `targets` names the format (core: `profile_set`)."""
    _need()
    return _profile_set(ctx, format_name)


def decide(desired, entry, observed_hash, **flags):
    """Core's ownership table (`decide`), with the observed managed hash (None: nothing there)."""
    _need()
    return _decide(desired, entry, None if observed_hash is None else Observed(observed_hash), **flags)


def entries(ctx, target: str) -> list:
    """This team's ledger entries for this plugin's format on `target`."""
    _need()
    return [e for e in ledger.entries(ctx) if e.format == FORMAT and e.target == target]


def _accepts_deps() -> bool:
    import inspect

    return ledger is not None and "deps" in inspect.signature(ledger.record).parameters


def record(
    ctx, *, target: str, profile: str, name: str, managed_sha256: str, managed_fields, source_digest: str
) -> None:
    _need()
    extra = {"deps": "parsed"} if _accepts_deps() else {}  # our Format supplies `strings`
    ledger.record(
        ctx,
        format=FORMAT,
        target=target,
        profile=profile,
        name=name,
        managed_sha256=managed_sha256,
        managed_fields=sorted(managed_fields),
        source_digest=source_digest,
        **extra,
    )


def forget(ctx, entry) -> None:
    _need()
    ledger.remove(ctx, entry)
