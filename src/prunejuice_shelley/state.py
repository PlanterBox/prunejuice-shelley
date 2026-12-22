"""Plugin state: the cached `/api/tools` per VM (`<state>/plugins/shelley/<vm>/tools.json`)."""

from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path

from prunejuice import paths

NAME = "shelley"


def root() -> Path:
    return paths.plugin_state_dir(NAME)


def tools_path(vm: str) -> Path:
    return root() / vm / "tools.json"


def write_json(path: Path, value: object) -> None:
    """Write atomically with owner-only permissions; never follows a symlink at the leaf."""
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(value, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp, path)
    except BaseException:
        Path(tmp).unlink(missing_ok=True)
        raise


def save_tools(vm: str, tools: list[str]) -> None:
    write_json(tools_path(vm), {"tools": sorted(set(tools))})


def load_tools(vm: str) -> set[str] | None:
    try:
        data = json.loads(tools_path(vm).read_text(encoding="utf-8"))
        tools = data["tools"]
        return {t for t in tools if isinstance(t, str)} if isinstance(tools, list) else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def all_cached_tools() -> set[str]:
    out: set[str] = set()
    try:
        for child in sorted(root().iterdir()):
            if child.is_dir() and (tools := load_tools(child.name)) is not None:
                out |= tools
    except OSError:
        pass
    return out


# The ledger holds one managed hash per profile and no field list (ADR-040 §5: hashes and ids only). The
# hash covers the fields prj SET, so the names of those fields are kept here, beside the tools cache. Losing
# this file is safe: a hash that cannot be re-derived reads as modified, and `--force` takes it over.


def managed_path(vm: str) -> Path:
    return root() / vm / "managed.json"


def _load_managed(vm: str) -> dict:
    try:
        data = json.loads(managed_path(vm).read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def managed_fields(vm: str, team: str, profile: str) -> list[str] | None:
    fields = _load_managed(vm).get(f"{team}/{profile}")
    return [f for f in fields if isinstance(f, str)] if isinstance(fields, list) else None


def save_managed(vm: str, team: str, profile: str, fields) -> None:
    data = _load_managed(vm)
    data[f"{team}/{profile}"] = sorted(fields)
    write_json(managed_path(vm), data)


def forget_managed(vm: str, team: str, profile: str) -> None:
    data = _load_managed(vm)
    if data.pop(f"{team}/{profile}", None) is not None:
        write_json(managed_path(vm), data)
