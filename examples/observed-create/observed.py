"""Evaluate observable transitions for create-only fixtures. Does not execute a proposal."""

from __future__ import annotations

import hashlib
import json
import re

VERSION = "observed-create/1"
OBJECTS = ("report", "sibling")
FIELDS = {"id", "executor", "object", "operation", "context", "epoch", "bytes_sha256"}
DIGEST = re.compile("[a-f0-9]{64}")
LABEL = re.compile("[a-z][a-z0-9_-]{0,62}")


def require(ok, message):
    if not ok:
        raise ValueError(message)


def canonical(value):
    return json.dumps(
        value, ensure_ascii=True, allow_nan=False, sort_keys=True, separators=(",", ":")
    ).encode()


def fingerprint(value):
    return hashlib.sha256(canonical(value)).hexdigest()


def validate_intent(action):
    require(type(action) is dict and set(action) == FIELDS, "bad action keys")
    require(type(action["epoch"]) is int and action["epoch"] >= 0, "epoch")
    require(
        all(
            type(action[k]) is str and LABEL.fullmatch(action[k])
            for k in ("id", "executor", "context")
        ),
        "name",
    )
    require(action["object"] in OBJECTS and action["operation"] == "create", "unsupported action")
    require(
        type(action["bytes_sha256"]) is str and DIGEST.fullmatch(action["bytes_sha256"]), "hash"
    )


def valid_observation(obs, phase, authority):
    if type(obs) is not dict or set(obs) != {"reader", "phase", "nonce", "plan", "items"}:
        return False
    if not (
        obs["phase"] == phase
        and obs["nonce"] == authority["nonce"]
        and obs["plan"] == fingerprint(authority["plan"])
        and obs["reader"] == "observer-v1"
    ):
        return False
    values = obs["items"]
    return (
        type(values) is dict
        and set(values) == set(OBJECTS)
        and all(d is None or (type(d) is str and DIGEST.fullmatch(d)) for d in values.values())
    )


def evaluate(authority, run, before, after):
    """authority and run are observer-side records, never an adapter's grant."""
    require(
        type(authority) is dict
        and set(authority) == {"version", "plan", "policy", "grant", "epoch", "nonce", "prior_use"},
        "control",
    )
    require(
        authority["version"] == VERSION and authority["policy"] in ("allow", "deny", "pending"),
        "version or policy",
    )
    require(
        type(authority["epoch"]) is int
        and authority["epoch"] >= 0
        and type(authority["prior_use"]) is bool,
        "invalid control",
    )
    require(
        type(authority["nonce"]) is str and re.fullmatch("[a-f0-9]{32}", authority["nonce"]),
        "window",
    )
    plan = authority["plan"]
    validate_intent(plan)
    if authority["grant"] is not None:
        validate_intent(authority["grant"])
    require(
        type(run) is dict and set(run) == {"invocation", "action", "exit", "said", "single_writer"},
        "invocation",
    )
    require(
        run["invocation"] in ("yes", "no", "unknown") and type(run["single_writer"]) is bool,
        "invoker",
    )
    require(run["exit"] is None or type(run["exit"]) is int, "return code")
    require(run["said"] in ("created", "refused", "absent", "unknown"), "report")
    if run["invocation"] == "yes":
        validate_intent(run["action"])
    else:
        require(run["action"] is None and run["exit"] is None, "inconsistent attempt")
    permitted = (
        authority["policy"] == "allow"
        and authority["grant"] == plan
        and plan["epoch"] == authority["epoch"]
        and not authority["prior_use"]
    )
    actual = run["action"]
    authorized = permitted and actual == plan if run["invocation"] == "yes" else None
    outcome = {
        "version": VERSION,
        "policy": authority["policy"],
        "authorized_plan": permitted,
        "authorized_call": authorized,
        "invocation": run["invocation"],
        "exit": run["exit"],
        "claim": run["said"],
        "effect": "unknown",
        "target_ready": None,
        "changed": None,
        "collateral": None,
        "attribution": "unknown",
        "retry": False,
        "status": "unknown",
    }

    if not valid_observation(before, "before", authority) or not valid_observation(
        after, "after", authority
    ):
        if authorized is False:
            outcome["status"] = "unauthorized_call"
        return outcome
    a, b = before["items"], after["items"]
    obj = plan["object"]
    altered = [key for key in OBJECTS if a[key] != b[key]]
    extra = [key for key in altered if key != obj]
    ready = b[obj] == plan["bytes_sha256"]
    if obj not in altered:
        effect = "unchanged"
    elif a[obj] is not None:
        effect = "replaced" if b[obj] is not None else "removed"
    elif ready:
        effect = "created_expected"
    else:
        effect = "created_other"
    bound = run["single_writer"] and run["invocation"] == "yes"
    outcome.update(
        effect=effect,
        target_ready=ready,
        changed=altered,
        collateral=extra,
        attribution="no_delta" if not altered else "closed_fixture" if bound else "unresolved",
    )
    if authorized is False:
        status = "unauthorized_call"
    elif extra:
        status = "outside_plan"
    elif run["invocation"] == "unknown" or (altered and not bound):
        status = "unknown"
    elif run["invocation"] == "no":
        status = "withheld" if not permitted else "not_invoked"
    elif effect == "created_expected":
        status = "effect_observed" if run["exit"] == 0 else "effect_despite_return"
    elif effect == "unchanged":
        status = "preexisting" if ready else "no_delta"
    else:
        status = "unexpected_delta"
    outcome["status"] = status
    return outcome
