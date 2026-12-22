"""The `prj shelley <action>` entry points: argument parsing, output and exit codes.

JSON goes to stdout, diagnostics to stderr.

Exit codes: 0 in sync, or fully applied · 1 changes pending (a plan), or a refusal in a plan ·
2 bad usage or missing configuration · 3 API, auth or tooling failure · 4 a write that refused a target.
"""

from __future__ import annotations

import json
import sys

from . import core, plan, secrets, status
from .api import ApiError, Client, HttpsTransport, SshTransport
from .errors import EXIT_API, EXIT_REFUSED, EXIT_USAGE, Failure

# Test seams: an httpx transport and a sleep function for the Shelley client. None in production.
TRANSPORT = None
SLEEP = None


def team_vms(ctx, only: list[str] | None) -> list[str]:
    value = ctx.properties.get("shelley.vms")
    configured = [v for v in value if isinstance(v, str)] if isinstance(value, (list, tuple)) else []
    if only:
        unknown = [v for v in only if v not in configured]
        if unknown:
            raise Failure(f"--vm {unknown[0]} is not in this team's shelley.vms")
        return list(only)
    if not configured:
        raise Failure("no VM: set the team property shelley.vms (`prj prop set shelley.vms NAME --team T`)")
    for vm in configured:
        if (problem := secrets.vm_problem(vm)) is not None:
            raise Failure(f"shelley.vms: {vm!r}: {problem}")
    return configured


def check_ref(ns) -> None:
    if ns.token_ref and (problem := secrets.ref_problem(ns.token_ref)) is not None:
        raise Failure(f"bad --token-ref: {problem}", EXIT_USAGE)


def open_client(ns, vm: str) -> Client:
    """A client for one VM: HTTPS with the token behind its reference, or the ssh fallback (no token)."""
    kwargs = {} if SLEEP is None else {"sleep": SLEEP}
    if ns.transport == "ssh":
        return Client(SshTransport(vm), **kwargs)
    token = secrets.resolve(ns.token_ref or secrets.default_ref(vm))
    return Client(HttpsTransport(vm, token, transport=TRANSPORT), token=token, **kwargs)


def _target_args(sp) -> None:
    sp.add_argument(
        "--vm", action="append", metavar="NAME", help="only this VM (default: the team's shelley.vms)"
    )
    sp.add_argument(
        "--token-ref",
        metavar="REF",
        help="where the token is: env:NAME, keychain:service/account or op://vault/item/field "
        "(default keychain:prj-shelley/<vm>). A reference, never the token itself",
    )
    sp.add_argument(
        "--transport",
        choices=("https", "ssh"),
        default="https",
        help="https through the exe.dev proxy (default), or ssh to the VM's unix socket (no token)",
    )
    sp.add_argument("--json", action="store_true", help="print one JSON object")


# --- profiles -----------------------------------------------------------------------------------------


def configure_profiles(sp) -> None:
    _target_args(sp)
    sp.add_argument("--write", action="store_true", help="apply the plan (default: plan only)")
    sp.add_argument(
        "--adopt", action="store_true", help="record a same-named profile whose content is already identical"
    )
    sp.add_argument(
        "--force",
        action="store_true",
        help="take over: overwrite a profile that is unowned or was edited on the VM",
    )
    sp.add_argument(
        "--prune", action="store_true", help="delete profiles prj wrote that the catalog no longer wants"
    )


def exit_code(reports: list[plan.VmReport], opts: plan.Options) -> int:
    items = [i for r in reports for i in r.items]
    if any(r.error for r in reports) or any(i.action == plan.ERROR for i in items):
        return EXIT_API
    if opts.write:
        return EXIT_REFUSED if any(i.action in (plan.REFUSE, plan.INVALID) for i in items) else 0
    return 0 if all(i.action == plan.OK for i in items) else 1


def render_plan(team: str, reports: list[plan.VmReport], opts: plan.Options) -> str:
    lines = [f"team {team}: " + ("write" if opts.write else "plan (nothing is written; add --write)")]
    for r in reports:
        lines.append(f"{r.vm}  https://{r.vm}.shelley.exe.xyz")
        if r.error:
            lines.append(f"  ERROR  {r.error}")
        for i in r.items:
            size = f"  [{i.bytes} bytes leave this machine]" if i.bytes and i.action not in (plan.OK,) else ""
            extra = f"  -- {i.detail}" if i.detail else ""
            lines.append(f"  {i.label():<34} {i.profile} -> {i.name}{size}{extra}")
        if not r.items and not r.error:
            lines.append("  nothing to publish")
    return "\n".join(lines)


def run_profiles(ns, ctx) -> int:
    opts = plan.Options(write=ns.write, adopt=ns.adopt, force=ns.force, prune=ns.prune)
    reports: list[plan.VmReport] = []
    error = ""
    code = 0
    try:
        check_ref(ns)
        vms = team_vms(ctx, ns.vm)
        views = core.profile_set(ctx, core.FORMAT)
        prepared = [plan.prepare(view) for view in views]
        for vm in vms:
            report = plan.VmReport(vm)
            reports.append(report)
            client = None
            try:
                client = open_client(ns, vm)
                report.items = plan.plan_vm(ctx, vm, client, prepared, opts).items
                if opts.write:
                    plan.write_vm(ctx, client, report, opts)
            except Failure as exc:
                report.error = str(exc)
            except ApiError as exc:
                report.error = str(exc)
            finally:
                if client is not None:
                    client.close()
        code = exit_code(reports, opts)
    except Failure as exc:
        error, code = str(exc), exc.code
    except KeyboardInterrupt:
        error, code = "interrupted; completed writes are recorded", EXIT_API
    if ns.json:
        print(
            json.dumps(
                {
                    "format": 1,
                    "team": ctx.team,
                    "write": opts.write,
                    "vms": [
                        {
                            "vm": r.vm,
                            "items": [i.public() for i in r.items],
                            **({"error": r.error} if r.error else {}),
                        }
                        for r in reports
                    ],
                    **({"error": error} if error else {}),
                    "exit": code,
                },
                indent=2,
                sort_keys=True,
            )
        )
    else:
        print(render_plan(ctx.team, reports, opts))
        if error:
            print(f"prj: shelley: {error}", file=sys.stderr)
    return code


# --- status -------------------------------------------------------------------------------------------


def configure_status(sp) -> None:
    _target_args(sp)
    sp.add_argument("--offline", action="store_true", help="read nothing from the VMs; show the ledger only")


def run_status(ns, ctx) -> int:
    try:
        check_ref(ns)
        result = status.build(ns, ctx, open_client)
    except Failure as exc:
        print(f"prj: shelley: {exc}", file=sys.stderr)
        return exc.code
    if ns.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    else:
        print(status.render(result))
    if any(v.get("error") for v in result["vms"]):
        return EXIT_API
    return 0 if result["ok"] else 1


# --- token (machine scope) ----------------------------------------------------------------------------


def configure_token(sp) -> None:
    sp.add_argument("vm", help="the VM name (<vm>.exe.xyz)")
    sp.add_argument(
        "--write",
        action="store_true",
        help="mint the token and store it in the Keychain (default: show the command)",
    )
    sp.add_argument("--json", action="store_true", help="print one JSON object")


def run_token(ns) -> int:
    ref = secrets.default_ref(ns.vm)
    if (problem := secrets.vm_problem(ns.vm)) is not None:
        print(f"prj: shelley: {problem}", file=sys.stderr)
        return EXIT_USAGE
    command = " ".join(secrets.mint_argv(ns.vm))
    result = {"vm": ns.vm, "ref": ref, "command": command, "written": False}
    code = 0
    if ns.write:
        try:
            secrets.store(ns.vm, secrets.mint(ns.vm))
            result["written"] = True
        except Failure as exc:
            result["error"], code = str(exc), exc.code
    if ns.json:
        print(json.dumps(result, indent=2, sort_keys=True))
    elif result["written"]:
        print(f"stored a VM-scoped token (port 9999, label prj) in the Keychain at {ref}")
        print("it is root-equivalent on the VM: revoke it from exe.dev if it leaks (label prj)")
    else:
        print(f"would run:  {command}")
        print(f"would store the token at {ref} (Keychain); it is never printed")
        if "error" in result:
            print(f"prj: shelley: {result['error']}", file=sys.stderr)
        else:
            print("nothing was run; add --write")
    return code
