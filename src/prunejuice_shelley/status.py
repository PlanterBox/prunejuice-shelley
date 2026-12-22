"""`prj shelley status`: what a publish here would use, and how each recorded profile stands on each VM.

Reads only: GET profiles and the Default template per VM (skipped with `--offline`). Reports
`shelley-base-changed` when a managed profile's marker records a Default other than the VM's live one.
"""

from __future__ import annotations

from . import core, shell
from .api import ApiError, Client
from .errors import Failure


def vm_status(ctx, vm: str, client: Client | None, ref: str, mode: str = "") -> dict:
    out: dict = {"vm": vm, "token_ref": ref, "token_mode": mode, "profiles": [], "findings": [], "info": []}
    entries = core.entries(ctx, vm)
    if client is None:
        out["profiles"] = [{"profile": e.profile, "name": e.name, "state": "recorded"} for e in entries]
        return out
    try:
        live = {p["name"]: p for p in client.profiles()}
        default = client.default_template()
        build = client.version()
    except ApiError as exc:
        out["error"] = str(exc)
        return out
    base = shell.sha256(default)
    for entry in entries:
        item = {"profile": entry.profile, "name": entry.name}
        profile = live.get(entry.name)
        if profile is None:
            item["state"] = "missing"
        else:
            fields = entry.managed_fields
            if not fields:
                item["state"] = "unverified"  # the record of which fields prj set is gone
            else:
                same = shell.managed_sha256(profile, fields) == entry.managed_sha256
                item["state"] = "ok" if same else "modified"
            marker = shell.marker_of(profile)
            if marker and marker["base"] not in ("none", base):
                old = marker["tag"] if marker["tag"] not in ("none", "unknown") else "an earlier build"
                out["findings"].append(
                    {
                        "code": "shelley-base-changed",
                        "profile": entry.profile,
                        "message": f"Shelley upgraded {old} \u2192 {build['tag']}; its Default changed since "
                        f"this profile was written; run `prj shelley profiles --team {ctx.team} --write`",
                    }
                )
            elif marker and marker["tag"] not in ("none", build["tag"]):
                out["info"].append(
                    {
                        "code": "shelley-tag-differs",
                        "profile": entry.profile,
                        "message": f"Shelley is {build['tag']}; recorded {marker['tag']}; Default unchanged",
                    }
                )
        out["profiles"].append(item)
    return out


def render(result: dict) -> str:
    lines = [f"team:        {result['team']}"]
    for vm in result["vms"]:
        lines.append(f"vm:          {vm['vm']}  (token {vm['token_mode']}: {vm['token_ref']})")
        if vm.get("error"):
            lines.append(f"  problem:   {vm['error']}")
        for p in vm["profiles"]:
            lines.append(f"  {p['state']:<9}  {p['profile']}  ({p['name']})")
        if not vm["profiles"] and not vm.get("error"):
            lines.append("  nothing recorded for this team yet")
        for f in vm.get("info", []):
            lines.append(f"  info: {f['profile']}: {f['message']}")
        for f in vm["findings"]:
            lines.append(f"  {f['code']}: {f['profile']}: {f['message']}")
    lines += [f"problem:     {p}" for p in result["problems"]]
    return "\n".join(lines)


def build(ns, ctx, open_client, token_mode) -> dict:
    problems: list[str] = []
    vms = list(ns.vm) if ns.vm else _property_vms(ctx)
    if not vms:
        problems.append("no VM: set the team property shelley.vms or pass --vm")
    result: dict = {"team": ctx.team, "vms": [], "problems": problems}
    for vm in vms:
        mode, ref = token_mode(ns, ctx, vm)
        client = None
        if not ns.offline:
            try:
                client = open_client(ns, vm, ctx)
            except Failure as exc:
                result["vms"].append(
                    {
                        "vm": vm,
                        "token_ref": ref,
                        "token_mode": mode,
                        "profiles": [],
                        "findings": [],
                        "error": str(exc),
                    }
                )
                continue
        try:
            result["vms"].append(vm_status(ctx, vm, client, ref, mode))
        finally:
            if client is not None:
                client.close()
    result["ok"] = not problems and all(
        not v.get("error")
        and not v["findings"]
        and all(p["state"] in ("ok", "recorded") for p in v["profiles"])
        for v in result["vms"]
    )
    return result


def _property_vms(ctx) -> list[str]:
    value = ctx.properties.get("shelley.vms")
    return [v for v in value if isinstance(v, str)] if isinstance(value, (list, tuple)) else []
