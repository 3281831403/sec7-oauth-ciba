"""OAuth 2.0 CIBA backchannel authentication: request, decision and polling.

The client starts a backchannel request with exactly one hint and an optional
binding message, the authentication device later approves or denies it, and the
client polls on an interval that only ever grows when it polls too early. The
polling machine is: lookup, client binding, expiry, decision state, interval,
token issue. Terminal states are immutable and the token is handed out once.
"""

from __future__ import annotations

from collections.abc import Mapping

HINT_FIELDS = ("login_hint", "login_hint_token", "id_token_hint")
BINDING_MAX = 40
SLOW_DOWN_STEP = 5
TERMINAL_STATES = ("approved", "denied", "consumed", "expired")


def _fail(reason):
    return {"ok": False, "reason": reason, "auth_req_id": None, "params": None}


def _poll_result(reason, record):
    return {
        "ok": False,
        "reason": reason,
        "status": record.get("status") if isinstance(record, Mapping) else None,
        "token": None,
    }


def select_hint(params):
    """Return the single backchannel hint carried by the request."""
    if not isinstance(params, Mapping):
        raise ValueError("parameters must be a mapping")
    present = [(name, params[name]) for name in HINT_FIELDS if name in params]
    if not present:
        raise ValueError("a backchannel authentication hint is required")
    if len(present) > 1:
        raise ValueError("exactly one backchannel authentication hint is allowed")
    name, value = present[0]
    if not isinstance(value, str) or not value:
        raise ValueError("the backchannel hint must be a non-empty string")
    return name, value


def validate_binding_message(value):
    """Accept an absent or short printable binding message."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("binding message must be a string")
    if not value:
        raise ValueError("binding message must not be empty")
    if len(value) > BINDING_MAX:
        raise ValueError("binding message is too long")
    if any(ord(char) < 32 or ord(char) > 126 for char in value):
        raise ValueError("binding message must be printable ascii")
    return value


def parse_interval(value):
    """Polling intervals are positive whole seconds."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise ValueError("interval must be an integer")
    if value <= 0:
        raise ValueError("interval must be positive")
    return value


def start_request(params, client, policy, state):
    """Create one backchannel authentication request."""
    if not isinstance(client, Mapping) or not isinstance(policy, Mapping):
        raise ValueError("client and policy must be mappings")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    client_id = client.get("client_id")
    if not isinstance(client_id, str) or not client_id:
        raise ValueError("client needs an identifier")
    if client.get("authenticated") is not True:
        return _fail("client")
    try:
        hint_name, hint_value = select_hint(params)
    except ValueError:
        return _fail("hint")
    try:
        binding = validate_binding_message(params.get("binding_message"))
    except ValueError:
        return _fail("binding")
    try:
        interval = parse_interval(policy.get("interval", 5))
    except ValueError:
        return _fail("interval")
    now = policy.get("now")
    expiry = policy.get("expiry")
    max_expiry = policy.get("max_expiry")
    for name, value in (("now", now), ("expiry", expiry), ("max_expiry", max_expiry)):
        if isinstance(value, bool) or not isinstance(value, int):
            raise ValueError(f"policy needs an integer {name}")
    requested = params.get("requested_expiry", expiry)
    if isinstance(requested, bool) or not isinstance(requested, int):
        return _fail("expiry")
    ceiling = min(expiry, max_expiry)
    if not 0 < requested <= ceiling:
        return _fail("expiry")

    sequence = state.get("seq", 0)
    if isinstance(sequence, bool) or not isinstance(sequence, int):
        raise ValueError("state seq must be an integer")
    sequence += 1
    state["seq"] = sequence
    auth_req_id = f"ciba{sequence:06d}"
    requests = state.setdefault("requests", {})
    if not isinstance(requests, dict):
        raise ValueError("state requests must be a mapping")
    requests[auth_req_id] = {
        "client_id": client_id,
        "hint": hint_name,
        "user": hint_value,
        "binding_message": binding,
        "status": "pending",
        "interval": interval,
        "expires_at": now + requested,
        "last_poll": None,
    }
    return {
        "ok": True,
        "reason": None,
        "auth_req_id": auth_req_id,
        "expires_at": now + requested,
        "interval": interval,
    }


def decide(state, auth_req_id, decision):
    """Apply the authentication device decision to a pending request."""
    if decision not in ("approve", "deny"):
        raise ValueError("decision must be approve or deny")
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    requests = state.get("requests")
    if not isinstance(requests, Mapping):
        raise ValueError("state requests must be a mapping")
    record = requests.get(auth_req_id)
    if record is None:
        return False
    if record.get("status") != "pending":
        return False
    record["status"] = "approved" if decision == "approve" else "denied"
    return True


def poll(state, auth_req_id, client_id, now):
    """Poll one backchannel request and hand out the token at most once."""
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    if not isinstance(client_id, str) or not client_id:
        raise ValueError("client identifier must be a non-empty string")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("now must be an integer")
    requests = state.get("requests")
    if not isinstance(requests, Mapping):
        raise ValueError("state requests must be a mapping")
    record = requests.get(auth_req_id)
    if record is None:
        return _poll_result("unknown", None)
    if record.get("client_id") != client_id:
        return _poll_result("client", record)
    if now >= record["expires_at"]:
        record["status"] = "expired"
        return _poll_result("expired", record)
    status = record.get("status")
    if status == "expired":
        return _poll_result("expired", record)
    if status == "denied":
        return _poll_result("access_denied", record)
    if status == "consumed":
        return _poll_result("invalid_grant", record)
    last_poll = record.get("last_poll")
    if last_poll is not None and now - last_poll < record["interval"]:
        record["interval"] += SLOW_DOWN_STEP
        return _poll_result("slow_down", record)
    record["last_poll"] = now
    if status == "approved":
        record["status"] = "consumed"
        return {
            "ok": True,
            "reason": None,
            "status": "consumed",
            "token": f"at-{auth_req_id}",
        }
    return _poll_result("authorization_pending", record)


def prune_requests(state, now):
    """Drop terminal and expired backchannel requests."""
    if not isinstance(state, Mapping):
        raise ValueError("state must be a mapping")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("now must be an integer")
    requests = state.get("requests", {})
    if not isinstance(requests, dict):
        raise ValueError("state requests must be a mapping")
    removed = 0
    for auth_req_id in sorted(requests):
        record = requests[auth_req_id]
        if record.get("status") in ("denied", "consumed", "expired") or now >= record["expires_at"]:
            del requests[auth_req_id]
            removed += 1
    return removed