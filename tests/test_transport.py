"""Transports, credentials, timeouts and retries."""

import json

import httpx
import pytest

from conftest import KEYCHAIN_ARGV
from fake import TOKEN, VM
from prunejuice_shelley import api, secrets
from prunejuice_shelley.errors import Failure


def test_token_comes_from_the_keychain_reference_by_default(env):
    env.run()
    assert env.proc_calls and env.proc_calls[0] == KEYCHAIN_ARGV


def test_a_token_reference_may_be_an_environment_variable(env, monkeypatch):
    monkeypatch.setenv("ZZ_SHELLEY_TOKEN", TOKEN)
    env.keychain.clear()
    assert env.run("--token-ref", "env:ZZ_SHELLEY_TOKEN")[0] == 1
    assert env.proc_calls == []


def test_a_missing_token_says_how_to_store_one_without_a_value(env):
    env.keychain.clear()
    code, text = env.run()
    assert code == 3 and "keychain:prj-shelley/zz-test-vm" in text and "prj shelley token" in text
    assert env.fake.requests == []


@pytest.mark.parametrize("bad", ["not-a-ref", "plain-token-value", "env:", "keychain:nope"])
def test_a_token_value_where_a_reference_belongs_is_refused_and_not_echoed(env, bad):
    code, text = env.run("--token-ref", bad)
    assert code == 2 and "reference" in text
    if bad.startswith(("not", "plain")):  # what looks like a value is never echoed back
        assert bad not in text
    assert env.fake.requests == []


@pytest.mark.parametrize(
    "value", ["zz-brief", "has space in it and more than twenty", "tokén-with-unicode-0123456789"]
)
def test_a_malformed_token_is_refused(env, monkeypatch, value):
    monkeypatch.setenv("ZZ_BAD", value)
    code, text = env.run("--token-ref", "env:ZZ_BAD")
    assert code == 3 and value not in text and env.fake.requests == []


def test_ssh_fallback_uses_the_unix_socket_path_and_no_token(env):
    env.keychain.clear()  # no token anywhere: ssh must not need one
    assert env.run("--write", "--transport", "ssh")[0] == 0
    assert {via for via, _ in env.fake.requests} == {"ssh"}
    assert all(argv[0] == "ssh" for argv in env.proc_calls)
    argv = env.proc_calls[0]
    assert (
        argv[:5] == ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10"] and argv[5] == f"{VM}.exe.xyz"
    )
    assert "--unix-socket ~/.config/shelley/shelley.sock" in argv[6] and "X-Shelley-Request: 1" in argv[6]
    assert "reviewer" in env.fake.profiles and TOKEN not in json.dumps(env.proc_calls)


def test_ssh_sends_the_body_on_stdin_never_on_the_command_line(env):
    seen = []
    real = env.run_proc
    env.run_proc = lambda argv, **kw: (seen.append((argv, kw.get("input"))), real(argv, **kw))[1]
    from prunejuice_shelley import proc

    proc.RUN = env.run_proc
    env.run("--write", "--transport", "ssh")
    posts = [(a, i) for a, i in seen if "POST" in a[6] and "profiles" in a[6] and "check" not in a[6]]
    assert posts and "--data-binary @-" in posts[0][0][6] and b"Review the change" in posts[0][1]
    assert "Review the change" not in posts[0][0][6]


def test_ssh_failure_is_an_api_failure(env):
    import subprocess

    from prunejuice_shelley import proc

    proc.RUN = lambda argv, **kw: subprocess.CompletedProcess(
        argv, 255, b"", b"Permission denied (publickey)."
    )
    code, text = env.run("--transport", "ssh")
    assert code == 3 and "ssh exit 255" in text


def test_the_https_timeout_is_bounded():
    assert api.TIMEOUT.connect <= 10 and api.TIMEOUT.read <= 30 and api.TIMEOUT.write <= 30
    transport = api.HttpsTransport(VM, TOKEN, transport=httpx.MockTransport(lambda r: httpx.Response(200)))
    assert transport._http.timeout == api.TIMEOUT and transport._http.follow_redirects is False


def test_a_timeout_is_exit_3_after_bounded_retries_for_reads_only(env):
    attempts = []

    def hang(method, path):
        attempts.append((method, path))
        raise httpx.ReadTimeout(f"timed out talking with {TOKEN}")

    env.fake.faults.append(hang)
    code, text = env.run()
    assert code == 3 and "ReadTimeout" in text and TOKEN not in text
    assert len(attempts) == api.ATTEMPTS and env.sleeps == [0.5, 1.0]


def test_writes_are_never_retried(env):
    posts = []

    def busy(method, path):
        if (method, path) == ("POST", "/api/profiles"):
            posts.append(1)
            return httpx.Response(503, json={"error": "busy"})

    env.fake.faults.append(busy)
    code, item = env.one("--write")
    assert (code, item["action"]) == (3, "error") and len(posts) == 1


def test_reads_retry_on_502_503_504_then_succeed(env):
    flaky = {"n": 0}

    def fault(method, path):
        if (method, path) == ("GET", "/api/profiles") and flaky["n"] < 2:
            flaky["n"] += 1
            return httpx.Response(503, json={"error": "starting"})

    env.fake.faults.append(fault)
    assert env.run()[0] == 1 and flaky["n"] == 2


def test_a_redirect_is_not_followed(env):
    env.fake.faults.append(
        lambda m, p: (
            httpx.Response(302, headers={"Location": "https://evil.example/"})
            if p == "/api/profiles"
            else None
        )
    )
    code, text = env.run()
    assert code == 3 and "HTTP 302" in text and "evil.example" not in text


def test_a_non_json_answer_is_an_error_not_a_crash(env):
    env.fake.faults.append(
        lambda m, p: httpx.Response(200, text="<html>proxy login</html>") if p == "/api/profiles" else None
    )
    code, text = env.run()
    assert code == 3 and "not JSON" in text


def test_vm_name_validation(env):
    for good in ("zz-test-vm", "a", "a1"):
        assert secrets.vm_problem(good) is None
    for bad in ("", "Zz", "-a", "a-", "a.b", "a/b", "a b", "x" * 64, 3, None):
        assert secrets.vm_problem(bad)
    env.vms = ["Evil/../vm"]
    code, text = env.run()
    assert code == 2 and env.fake.requests == []


def test_a_failure_helper_never_carries_the_token():
    with pytest.raises(Failure) as exc:
        secrets.resolve("env:ZZ_NOT_SET_ANYWHERE")
    assert "ZZ_NOT_SET_ANYWHERE" in str(exc.value)
