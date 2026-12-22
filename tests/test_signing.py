"""Local signing: a 5-minute, port-9999 token minted per run from a public key file, never stored."""

import base64
import json

import httpx
import pytest

from conftest import KEY, SIG_LINES, TOKEN
from fake import VM
from prunejuice_shelley import secrets, signing

NOW = 1_700_000_000
PERMS = b'{"exp":1700000300,"ports":[9999]}'
SIG = "".join(SIG_LINES).replace("=", "").replace("+", "-").replace("/", "_")
EXPECTED = "exe0." + base64.urlsafe_b64encode(PERMS).decode().rstrip("=") + "." + SIG


@pytest.fixture
def signed(env, monkeypatch):
    monkeypatch.setattr(signing, "NOW", lambda: NOW)
    env.fake.now = lambda: NOW
    env.properties["shelley.signing-key"] = KEY
    env.keychain.clear()  # a Keychain token must not be needed
    return env


def test_perms_json_is_exact_and_always_has_an_expiry(signed):
    signed.run()
    ((argv, stdin),) = signed.signed
    assert stdin == PERMS and argv == ["ssh-keygen", "-Y", "sign", "-f", KEY, "-n", "v0@zz-test-vm.exe.xyz"]
    assert signing.perms_json(0) == '{"exp":300,"ports":[9999]}'
    assert json.loads(PERMS) == {"exp": NOW + 300, "ports": [9999]}


def test_the_token_is_exe0_perms_dot_signature_in_b64url(signed):
    token = signing.mint(VM, KEY)
    assert token == EXPECTED
    assert token.count(".") == 2 and not set(token) & set("=+/\n ")


def test_the_fake_accepts_it_and_sees_exp_within_five_minutes_and_only_port_9999(signed, monkeypatch):
    import time

    monkeypatch.setattr(signing, "NOW", time.time)
    before = time.time()
    code, text = signed.run()
    assert code == 1  # a plan with something to create
    (vm, perms), *_ = signed.fake.signed_seen
    assert vm == VM and perms["ports"] == [9999] and set(perms) == {"exp", "ports"}
    assert before + 299 <= perms["exp"] <= time.time() + 300
    assert all(p["ports"] == [9999] and p["exp"] <= time.time() + 300 for _, p in signed.fake.signed_seen)


def test_nothing_is_stored_or_read_from_the_keychain(signed):
    signed.run("--write")
    assert not [a for a in signed.proc_calls if a[0] in ("security", "ssh")]
    assert [a[0] for a in signed.proc_calls] == ["ssh-keygen"] * len(signed.proc_calls)
    from prunejuice import paths

    disk = "".join(p.read_text(errors="replace") for p in paths.state_dir().rglob("*") if p.is_file())
    assert EXPECTED not in disk and SIG not in disk and signed.keychain == {}


def test_a_new_token_is_signed_for_each_run(signed):
    signed.run()
    signed.run()
    assert len(signed.signed) == 2


def test_the_keychain_is_the_fallback_only_when_the_key_is_unset(env):
    code, _ = env.run()
    assert code == 1 and env.signed == [] and env.proc_calls[0][0] == "security"


def test_an_explicit_token_ref_wins_over_the_signing_key(signed, monkeypatch):
    monkeypatch.setenv("ZZ_TOK", TOKEN)
    assert signed.run("--token-ref", "env:ZZ_TOK")[0] == 1 and signed.signed == []


def test_a_failed_signature_is_an_api_failure_that_names_the_agent(signed):
    signed.sign_fails = True
    code, text = signed.run()
    assert code == 3 and "ssh-agent" in text and signed.fake.requests == []


def test_a_signature_in_the_wrong_shape_is_refused(signed, monkeypatch):
    import subprocess

    from prunejuice_shelley import proc

    monkeypatch.setattr(
        proc, "RUN", lambda argv, **kw: subprocess.CompletedProcess(argv, 0, b"not a signature", b"")
    )
    with pytest.raises(Exception, match="no signature"):
        signing.mint(VM, KEY)


@pytest.mark.parametrize("action", ["profiles", "status"])
@pytest.mark.parametrize("as_json", [False, True])
@pytest.mark.parametrize("how", ["echoed-error", "timeout", "crash", "plain", "write"])
def test_the_signed_token_is_scrubbed_exactly_like_the_sentinel(signed, action, as_json, how):
    echo = {
        "echoed-error": lambda m, p: (
            httpx.Response(403, json={"error": f"bad bearer {EXPECTED}"}) if p == "/api/tools" else None
        ),
    }
    if how in echo:
        signed.fake.faults.append(echo[how])
    elif how == "timeout":

        def hang(m, p):
            raise httpx.ReadTimeout(f"timed out {EXPECTED}")

        signed.fake.faults.append(hang)
    elif how == "crash":

        def boom(m, p):
            raise RuntimeError(EXPECTED)

        signed.fake.faults.append(boom)
    args = ["--json"] if as_json else []
    if how == "write" and action == "profiles":
        args.append("--write")
    code, out, err = signed.prj(action, *args)
    for secret in (EXPECTED, SIG, "SENTINELSIGNATUREBODY"):
        assert secret not in out + err, secret
    from prunejuice import paths

    disk = "".join(p.read_text(errors="replace") for p in paths.state_dir().rglob("*") if p.is_file())
    assert EXPECTED not in disk and SIG not in disk
    if how == "echoed-error" and action == "profiles":
        assert "[token]" in out + err


def test_the_token_header_carries_the_signed_token_and_the_shelley_header(signed):
    signed.run()
    assert all(h["x-exedev-authorization"] == f"Bearer {EXPECTED}" for h in signed.fake.headers_seen)
    assert all(h["x-shelley-request"] == "1" for h in signed.fake.headers_seen)


# --- the `token` action in signing mode; the property; status -------------------------------------------------


def test_token_in_signing_mode_does_nothing_on_write_except_explain(env):
    code, out, err = env.prj("token", VM, "--signing-key", KEY, "--write", scope=())
    assert code == 0 and env.proc_calls == [] and env.minted == [] and env.keychain == {VM: TOKEN}
    assert "signing mode" in out and "does nothing" in out and "ssh-key add" in out
    assert f"ssh-keygen -Y sign -f {KEY} -n v0@zz-test-vm.exe.xyz" in out


def test_token_in_signing_mode_json(env):
    code, out, _ = env.prj("token", VM, "--signing-key", KEY, "--json", scope=())
    data = json.loads(out)
    assert data["mode"] == "signing" and data["written"] is False and data["key"] == KEY


def test_token_without_a_key_says_it_is_keychain_mode(env):
    code, out, _ = env.prj("token", VM, scope=())
    assert "keychain mode" in out and "shelley.signing-key" in out and env.proc_calls == []


def test_status_reports_the_token_mode(signed):
    code, data = signed.json(action="status")
    assert data["vms"][0]["token_mode"] == "signing" and data["vms"][0]["token_ref"] == KEY
    code, text = signed.run(action="status")
    assert "signing" in text


def test_status_offline_reports_keychain_mode_without_a_key(env):
    code, data = env.json("--offline", action="status")
    assert data["vms"][0]["token_mode"] == "keychain" and env.proc_calls == []


def test_a_public_key_check_is_all_the_property_asks():
    assert signing.key_problem("~/.ssh/prj.pub") is None
    assert signing.key_problem("~/.ssh/id_ed25519") and signing.key_problem("")
    assert secrets.MIN_TOKEN >= 20
