"""Public smoke tests for CIBA backchannel authentication."""

from __future__ import annotations

import pytest

from oauthciba import (
    decide,
    parse_interval,
    poll,
    select_hint,
    start_request,
    validate_binding_message,
)

CLIENT = {"client_id": "client-1", "authenticated": True}
HINT = {"login_hint": "alice@example.com"}


def policy(**overrides):
    value = {"now": 1000, "interval": 5, "expiry": 120, "max_expiry": 300}
    value.update(overrides)
    return value


def started(params=None, policy_value=None):
    state = {}
    result = start_request(params or HINT, CLIENT, policy_value or policy(), state)
    return result, state


def test_exactly_one_hint_is_required():
    assert select_hint({"login_hint": "a"}) == ("login_hint", "a")
    with pytest.raises(ValueError):
        select_hint({"login_hint": "a", "id_token_hint": "b"})
    with pytest.raises(ValueError):
        select_hint({"binding_message": "confirm"})


def test_binding_message_boundary_is_forty():
    assert validate_binding_message("x" * 40) == "x" * 40
    assert validate_binding_message(None) is None
    with pytest.raises(ValueError):
        validate_binding_message("x" * 41)


def test_interval_must_be_positive():
    assert parse_interval(5) == 5
    with pytest.raises(ValueError):
        parse_interval(0)
    with pytest.raises(ValueError):
        parse_interval(-1)


def test_polling_at_the_expiry_instant_is_expired():
    result, state = started()
    auth_req_id = result["auth_req_id"]

    assert poll(state, auth_req_id, "client-1", 1119)["reason"] == "authorization_pending"
    expired = poll(state, auth_req_id, "client-1", 1120)
    assert expired["ok"] is False
    assert expired["reason"] == "expired"


def test_the_token_is_handed_out_once():
    result, state = started()
    auth_req_id = result["auth_req_id"]
    assert decide(state, auth_req_id, "approve") is True

    first = poll(state, auth_req_id, "client-1", 1000)
    second = poll(state, auth_req_id, "client-1", 1010)
    assert first["ok"] is True
    assert first["token"] == f"at-{auth_req_id}"
    assert second["ok"] is False
    assert second["reason"] == "invalid_grant"