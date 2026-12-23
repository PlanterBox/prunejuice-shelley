# prunejuice-shelley

A [PruneJuice](https://github.com/PlanterBox/prunejuice) plugin named `shelley`. `prj shelley profiles`
publishes the agent profiles of a team (ADR-040) as [Shelley](https://exe.dev) profiles on the exe.dev VMs the
team lists. It is a plan unless you pass `--write`. The catalog stays the source of truth: prj never reads a
profile back into the catalog.

It declares one profile format, `shelley-profile`, through core's `profile_formats` hook. Core (`prj validate`)
runs the format's offline check on each shell.

## Install

```bash
uv tool install --editable <prunejuice repo> --with-editable <this repo>
```

Needs a prunejuice with the profile publisher API at `59d38a7` or later (ADR-040 phases A-B and the review fixes:
`profile_set` with `ProfileView.deps`, `decide`, `ledger.record(..., managed_fields, deps)`, `Format.strings`,
`scan_secrets`). An older prunejuice loads the plugin but refuses `profiles` with `shelley-core-missing`.
Development uses the `agent-profiles` worktree through a path source in `pyproject.toml`; switch it to the
git source once that has merged. `uv.lock` is not tracked (it records a local path).

Enable it for a team (`teams.<team>.plugins`), list its VMs, and give the profile's entry the format:

```bash
prj prop set shelley.vms my-vm --team <team>             # a list: repeat or comma-separate as prj prop does
```
```toml
[teams.<team>.profiles.reviewer]
base = "reviewer"
targets = ["shelley-profile"]       # the consent: this format publishes for this team
```

## Use

```bash
prj prop set shelley.signing-key ~/.ssh/prj-shelley.pub --team <team>   # recommended: no token is stored
prj shelley token <vm> [--team T] [--signing-key PUBKEY]  # which token mode applies, and what it would run (runs nothing)
prj shelley token <vm> --write          # keychain mode only: mint a token and store it in the Keychain
prj shelley status [--team T] [--offline] [--json]
prj shelley profiles [--team T]         # the plan: reads only
prj shelley profiles --team T --write   # apply it
prj shelley profiles --team T --write --prune --json
```

`profiles` flags: `--write` apply · `--adopt` record a same-named profile whose content is already identical ·
`--force` take over a profile that is unowned or was edited on the VM · `--prune` delete profiles prj wrote that
the catalog no longer wants · `--vm NAME` (repeatable) only these VMs, which must be in the team's own `shelley.vms` (never a project's; an unlisted VM is refused with exit 2 before any credential is read or signed) · `--token-ref REF` · `--transport
https|ssh` · `--json`. Flags must be spelled out in full.

### What a write does, per profile

1. Plan: `GET /api/profiles`, `/api/tools` (cached under `<state>/plugins/shelley/<vm>/tools.json`),
   `/api/system-prompt` (always the running binary's built-in Default: Shelley ignores a `profile` parameter, so
   none is sent) and `/version`, then `POST /api/system-prompt/check` on the exact prompt it would save. A
   refusal there is shown with Shelley's `line`, `column` and `message`. Nothing is written.
2. `--write`: re-`GET` right before each save and refuse (`changed-since-plan`) if the profile differs from the
   plan's reading in any writable field; save a **complete** body (the live object's writable fields with the
   shell's fields overlaid, because PUT is a full replace); `GET` again and compare; only then record the
   ledger entry. A `POST` answered 409 is not retried: it is reported as `unowned-target`.

### New profiles start from Default

Shelley stores a zero value for every field a `POST` omits (keep-warm 0, no compaction). So a **create** builds its
body from the live **Default** profile's writable settings (not its name or prompt, which prj composes) and
overlays the shell; the plan says `other settings copied from Default`. Those inherited settings are not
managed: they are not in the ledger's `managed_fields` or the hash, so tuning them in the Shelley UI is never a
modification, exactly as on an update (which overlays the live object). Without a Default the plan says so.

### The composed prompt

A shell with no `system_prompt` gets exactly: the marker, the live Default template with its trailing newlines
trimmed, one blank line, then the instructions with every `{{` written `{{"{{"}}`:

```
{{- /* prj:managed team=T profile=P base=<sha256 of the Default> tag=<Shelley tag> commit=<short> src=<digest> */ -}}<Default>

<instructions>
```

A shell may instead carry its own persona as `system_prompt`, with `{prj:instructions}` exactly once. The
marker is put in front, the instructions are escaped at the slot, and bound property values are escaped too;
the author's own `{{.WorkingDirectory}}` passes through unchanged. When Shelley's Default changes (an upgrade),
the plan says `update (Shelley upgraded v0.2284… → v0.2290…)` (low alarm; `change` is `base` in `--json`). A
Shelley upgrade whose Default digest is **unchanged** is not an update: the marker keeps the tag and commit of
the last write, the plan says `ok (Shelley <new>; recorded <old>)` and nothing is re-PUT; `status` notes it at
info level (`shelley-tag-differs`). A content change is `change: content`, and both is `content changed; Shelley
upgraded …`. Only a changed Default digest raises `shelley-base-changed` in `status`.

The Shelley name of a profile is the shell's `name` when it has one, else the catalog profile name. The shell
holds Shelley's writable fields only: never `builtin`, `default`, `user_edited` or `project` (Shelley answers
400, and the plugin refuses the shell first). Unknown fields are a 400 too, so the field set is closed.

### Ownership (`decide`)

The ledger (`state/receipts/profile/shelley/`) holds hashes and ids, never text. A profile's `managed_sha256`
covers only the fields prj sets; settings tuned in the Shelley UI that the shell does not set (compaction, voice)
are outside it and are kept, because the write overlays the live object. The names of the fields that hash
covers are kept in the ledger entry (`managed_fields`, names only); an entry without them reads as modified
until `--force`.

| Plan says | Meaning |
|---|---|
| `create` / `ok` / `update` | no profile there / nothing to do / the parts or shell changed |
| `update (Shelley upgraded A → B)` | Shelley's Default template changed since the profile was written |
| `adopt` | `--adopt`: the live profile already equals the desired one; only the ledger is written |
| `missing` | prj wrote it and it is gone; recreated on `--write` |
| `orphan` | prj wrote it and the catalog no longer wants it; deleted only with `--prune` |
| `REFUSE unowned-target` | a profile of that name exists that prj did not write |
| `REFUSE modified-target` | edited on the VM since prj wrote it |
| `REFUSE renamed-target` | the marker is under another name (a rename in the UI), found at plan time or on the pre-write re-GET; never a twin, not even with `--force`: rename it back or delete it, then run again |
| `REFUSE protected-target` | the live profile is a built-in, the default or a project profile (or the shell names `Default`/`Assistant`); no flag overrides this, at plan, pre-write and before every DELETE |
| `REFUSE unknown-live-field NAME` | the live profile has a field this plugin does not know (Shelley schema drift); a full replace would drop it |
| `REFUSE changed-since-plan` | it changed between the plan's read and the write |
| `invalid` | cannot be published: a bad shell, an unknown tool, a prompt Shelley's dry run refuses, a built-in or project profile |

## Safety

- **Destinations are the team's own `shelley.vms`** (the team-level property, never a project's) and every
  action (`profiles`, `status`, `token`) checks `--vm`/`<vm>` against it before a credential is read or signed
  and before any transport exists. `token` is a team action for that reason (`--team`/cwd).
- **What leaves the machine** is stated per target in the plan: the host, the bytes of the full body a save
  would send, the bytes of the serialized request sent to the remote dry run (`POST /api/system-prompt/check`, which runs for
  every valid profile and is reported even when Shelley refuses the prompt), and the names (never values) of the variables bound.
- **Secrets** are scanned, keys and values, before any request that carries shell data (the remote dry run included) and before any diagnostic that could echo them; a refusal gives the reason only. They are scanned in the parsed, bound string values (`Format.strings` and core's `scan_secrets`) and in
  the body right before it is sent; the marker's digests are not scanned.

- **Local signing is the default when `shelley.signing-key` is set: prj stores no token.** Per run it signs
  `exe0.<b64url PERMS>.<b64url SSHSIG>` with `PERMS = {"exp":<now+300>,"ports":[9999]}` (compact JSON; `exp` is
  always set, so a token lives five minutes and reaches only Shelley's port) by running
  `ssh-keygen -Y sign -f <key> -n v0@<vm>.exe.xyz` with PERMS on stdin. The key is a **public** key file, so
  `ssh-keygen` signs through ssh-agent and prj never reads a private key. It must be registered on your exe.dev
  account (`ssh exe.dev ssh-key add`; a dedicated key means one revocation kills every token it signed); prj cannot
  check that. Docs: https://exe.dev/docs/https-api-local-key.md,
  https://exe.dev/docs/https-api.md#granular-permissions. **Not yet verified against a live VM** (P-SHELLEY).
  An explicit `--token-ref` wins over the key. `token <vm> --write` does nothing in signing mode (the team's `shelley.signing-key` or `--signing-key`) but explain: no ssh, no Keychain write.
- **Keychain fallback** (only when `shelley.signing-key` is unset): the token is root-equivalent on the VM (port 9999 reaches the Shelley service). It is a `secret-ref`
  only: `keychain:prj-shelley/<vm>` by default, or `--token-ref env:NAME | keychain:svc/acct | op://...`. A
  value where a reference belongs is refused and not echoed. The token is never printed, logged, put in the
  ledger or in an exception: every token read or minted during an action is registered and replaced by
  `[token]` in stdout, stderr, `--json` and prj error text by the output sink (`output.py`), and an unexpected
  exception is reduced to its type name. It travels only in the `X-Exedev-Authorization` header.
- `token <vm> --write` runs `ssh exe.dev ssh-key generate-api-key --label=prj --vm=<vm> --ports=9999 --exp=30d --json` (a 30-day token; the JSON is read for `token` or `api_key`, anything else is refused) and stores
  the result with `security -i` (the token goes on stdin, never on a command line). The `prj` label lets you
  revoke it from exe.dev. Without `--write` it only prints the command.
- Every request carries `X-Shelley-Request: 1`. Timeouts are bounded (5 s connect, 20 s otherwise); only reads
  are retried; redirects are not followed; environment proxies are ignored.
- **Fallback transport** `--transport ssh`: `ssh <vm>.exe.xyz curl --unix-socket ~/.config/shelley/shelley.sock`
  with the body on stdin. It needs no token.
- **Nothing leaves without two consents** (the team lists the plugin; the entry's `targets` names the format),
  and the plan states how many bytes of each prompt would leave. Core refuses secret-shaped parts and shells.
- prj never touches Shelley's built-ins or project profiles and never sets a default profile.
- A publish reaches **new conversations only**: a conversation snapshots its settings when it starts.

## Exit codes

0 in sync or fully applied · 1 changes pending or a refusal in a plan · 2 bad usage or missing configuration ·
3 API, auth or tooling failure · 4 a write that refused a target.

## Tests

`uv run pytest` runs against a strict in-process fake of the Shelley API (`tests/fake.py`) and real prunejuice
core: an unknown field is a 400, PUT is a full replace and cannot rename, a duplicate POST is 409, templates
are checked, and the `X-Shelley-Request` header and the token are required. The suite blocks sockets and
processes, and fails if an httpx client is built without a mock transport. Fixtures use synthetic VM names
(`zz-test-vm`). Run anything that calls `prj` with `PRJ_STATE_DIR=$(mktemp -d)`.

## Developing

The suite passes (414 tests, ruff clean) against prunejuice's `agent-profiles` branch at commit `59d38a7`
(ADR-040 phases A-B and the review fixes: `managed_fields`, `Format.strings`, `scan_secrets`), through the path source in `pyproject.toml`.
Re-run it against the commit you point that source at: `PRJ_STATE_DIR=$(mktemp -d) uv run pytest`.

## Adding an action

Add `configure_<name>` / `run_<name>` to `commands.py` and one `_action(registry, "<name>", ...)` line in
`register_commands` (`__init__.py`): every action then refuses abbreviated flags and prints through the
token-redacting sink.
