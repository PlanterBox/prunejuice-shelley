"""prunejuice-shelley: the `shelley` PruneJuice plugin (`prj shelley <action>`).

Publishes prj agent profiles (ADR-040) as Shelley profiles on exe.dev VMs: `profiles` (plan by default,
`--write` applies), `status`, and a machine-scope `token <vm>`. The team property `shelley.vms` lists the VMs.
The token is a `secret-ref` (Keychain `keychain:prj-shelley/<vm>`), never printed, logged or stored in the
ledger. To add an action, see "Adding an action" in the README.
"""

from __future__ import annotations

import importlib

from prunejuice.plugins import About, PropSpec, hookimpl

__version__ = "0.1.0"
PRUNEJUICE_API = 1


def _vm_check(value: object) -> str | None:
    from . import secrets

    for vm in value if isinstance(value, (list, tuple)) else [value]:
        if (problem := secrets.vm_problem(vm)) is not None:
            return problem
    return None


def _key_check(value: object) -> str | None:
    from . import signing

    return signing.key_problem(value)


@hookimpl
def property_keys():
    return [
        PropSpec(
            "shelley.vms",
            "exe.dev VM names running Shelley that this team publishes profiles to",
            scope="team",
            list=True,
            check=_vm_check,
            example="my-vm",
        ),
        PropSpec(
            "shelley.signing-key",
            "SSH PUBLIC key file registered on your exe.dev account: prj signs a 5-minute token per run with "
            "it (through ssh-agent) and stores no token. Unset: a Keychain token is used",
            scope="team",
            kind="path",
            check=_key_check,
            example="~/.ssh/prj-shelley.pub",
        ),
    ]


@hookimpl
def profile_formats():
    from . import core, shell

    return [
        core.Format(
            name=core.FORMAT,
            slot="system_prompt ({prj:instructions})",
            remote=True,
            takes_effect="new conversations",
            check=shell.check,
            **core.format_extras(shell.strings),
        )
    ]


@hookimpl
def plugin_about():
    return About(
        summary="Publishes prj agent profiles as Shelley profiles on exe.dev VMs (plan first).",
        url="https://github.com/PlanterBox/prunejuice-shelley",
        reads=("<vm>.shelley.exe.xyz /api (profiles, tools, system-prompt)", "Keychain prj-shelley/<vm>"),
        writes=("Shelley profiles on the VMs in shelley.vms", "state/receipts/profile/shelley"),
    )


def _configure(target: str):
    """Wrap an action's `configure` so every shelley action refuses abbreviated flags (`--writ` must not
    mean `--write`)."""

    def configure(sp):
        sp.allow_abbrev = False
        module, _, name = target.partition(":")
        getattr(importlib.import_module(module), name)(sp)

    return configure


def _run(target: str):
    """Wrap an action's `run` in the output sink (the token never reaches stdout or stderr)."""

    def run(*args, **kwargs):
        from .output import guarded

        module, _, name = target.partition(":")
        return guarded(getattr(importlib.import_module(module), name))(*args, **kwargs)

    return run


def _action(registry, name: str, help: str, scope: str = "team") -> None:
    registry.action(
        name,
        help=help,
        configure=_configure(f"prunejuice_shelley.commands:configure_{name}"),
        run=_run(f"prunejuice_shelley.commands:run_{name}"),
        scope=scope,
    )


@hookimpl
def register_commands(registry):
    _action(registry, "profiles", "publish the team's profiles to Shelley (plan unless --write)")
    _action(registry, "status", "how each published profile stands on each VM (reads only)")
    _action(
        registry, "token", "how the token for one of the team's VMs is made (--write: Keychain mode only)"
    )
