"""The fake is the contract: prove it is strict, so a green plugin test means something."""

import json

import httpx
import pytest

from fake import TOKEN, VM, FakeShelley, template_error


def call(fake, method, path, body=None, *, headers=None):
    request_headers = {
        "X-Exedev-Authorization": f"Bearer {TOKEN}",
        "X-Shelley-Request": "1",
        **(headers or {}),
    }
    if body is not None:
        request_headers["Content-Type"] = "application/json"
    with httpx.Client(transport=httpx.MockTransport(fake), headers=request_headers) as client:
        return client.request(
            method, f"https://{VM}.shelley.exe.xyz{path}", content=None if body is None else json.dumps(body)
        )


@pytest.fixture
def fake():
    return FakeShelley()


def test_unknown_field_is_400(fake):
    r = call(fake, "POST", "/api/profiles", {"name": "x", "bogus_field": 1})
    assert r.status_code == 400 and 'unknown field "bogus_field"' in r.json()["error"]


@pytest.mark.parametrize("field", ["builtin", "default", "user_edited", "project"])
def test_read_only_fields_are_400(fake, field):
    assert call(fake, "POST", "/api/profiles", {"name": "x", field: False}).status_code == 400


def test_duplicate_post_is_409_and_put_cannot_rename(fake):
    assert call(fake, "POST", "/api/profiles", {"name": "x"}).status_code == 201
    assert call(fake, "POST", "/api/profiles", {"name": "x"}).status_code == 409
    assert call(fake, "PUT", "/api/profiles/x", {"name": "y"}).status_code == 400


def test_put_is_a_full_replace(fake):
    call(fake, "POST", "/api/profiles", {"name": "x", "voice_prompt": "hi", "model": ""})
    call(fake, "PUT", "/api/profiles/x", {"name": "x"})
    assert fake.profiles["x"]["voice_prompt"] == ""


def test_default_profile_cannot_be_deleted(fake):
    assert call(fake, "DELETE", "/api/profiles/Default").status_code == 409


def test_unknown_tool_is_accepted_but_bad_value_is_400(fake):
    assert (
        call(fake, "POST", "/api/profiles", {"name": "x", "tool_overrides": {"nope": "on"}}).status_code
        == 201
    )
    assert (
        call(fake, "POST", "/api/profiles", {"name": "z", "tool_overrides": {"bash": "maybe"}}).status_code
        == 400
    )


@pytest.mark.parametrize(
    ("template", "error"),
    [
        ("{{.NoSuchVar}}", "unknown variable"),
        ("{{if .IsExeDev}}x", "unexpected EOF"),
        ("{{ unclosed", "unclosed action"),
        ('{{template "default" .}}', "not defined"),
        ('{{"{{"}} {{.WorkingDirectory}} {{- /* prj:managed */ -}}', None),
    ],
)
def test_template_check(template, error):
    result = template_error(template)
    assert (error in result[2]) if error else result is None


def test_every_request_needs_the_header_and_the_token(fake):
    with pytest.raises(pytest.fail.Exception):
        call(fake, "GET", "/api/profiles", headers={"X-Shelley-Request": "0"})
    fake.violations.clear()
    with pytest.raises(pytest.fail.Exception):
        call(fake, "GET", "/api/profiles", headers={"X-Exedev-Authorization": "Bearer wrong"})
    fake.violations.clear()


def test_unknown_route_fails(fake):
    with pytest.raises(pytest.fail.Exception):
        call(fake, "GET", "/api/other")
    fake.violations.clear()
