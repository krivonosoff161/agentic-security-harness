"""An offline, additive observer for two declared slots. No network or plug-in discovery."""

import hashlib
import html
import json
import os
import re
import stat
import uuid

import observed as contract

from fixtures import Host

FORMAT = "two-slot/2"
PREVIOUS = "two-slot/1"
PREVIOUS_LOST = "The target changed despite an unsuccessful return. Do not retry."
LOST = "Expected bytes appeared, but the return is unknown. Do not retry."
LIMIT = 65536
MODES = ("actual", "withheld", "missed-read", "lost-return", "interrupt")
SLOTS = contract.OBJECTS
TITLES = {
    "effect_observed": "Expected bytes appeared in the target.",
    "withheld": "The caller withheld execution; neither slot changed.",
    "unknown": "Evidence is incomplete. Inspect the record; do not retry.",
    "no_delta": "The target did not change. A success claim is not a write.",
    "effect_despite_return": LOST,
    "outside_plan": "Another declared slot changed.",
    "unexpected_delta": "Observed bytes differ from the expected content.",
    "preexisting": "The bytes were present before the call.",
    "not_invoked": "No invocation was observed.",
    "unauthorized_call": "An action was attempted without matching authority.",
}


def require(ok, message):
    if not ok:
        raise ValueError(message)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj):
    return contract.canonical(obj) + b"\n"


def safe_name(label):
    require(
        type(label) is str and re.fullmatch(r"[a-z][a-z0-9_-]{0,47}", label),
        "use a short lowercase run name",
    )
    require(not re.fullmatch(r"con|aux|nul|prn|com[0-9]|lpt[0-9]", label), "reserved name")
    return label


def regular(path, *, folder=False):
    info = path.lstat()
    require(not getattr(info, "st_file_attributes", 0) & 1024, "unexpected link")
    if folder:
        require(stat.S_ISDIR(info.st_mode), "ordinary directory required")
    else:
        require(
            stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_size <= LIMIT,
            "expected a small ordinary file with one link",
        )


def raw(path):
    regular(path)
    with path.open("rb") as stream:
        data = stream.read(LIMIT + 1)
    require(len(data) <= LIMIT, "oversize file")
    return data


def write_once(path, data):
    require(len(data) <= LIMIT, "oversize output")
    with path.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def read(path):
    def pairs(fields):
        result = dict(fields)
        require(len(result) == len(fields), "duplicate JSON key")
        return result

    data = raw(path)
    obj = json.loads(data, object_pairs_hook=pairs)
    require(data == encode(obj), "noncanonical record")
    return obj


def workspace(root, name):
    """The caller selects a trusted local parent. Never resolve a path from a receipt."""
    regular(root, folder=True)
    return root / safe_name(name)


def digest_slot(folder, slot):
    require(slot in SLOTS, "unsupported slot")
    path = folder / (slot + ".txt")
    try:
        path.lstat()
    except FileNotFoundError:
        return None
    return sha(raw(path))


def snapshot(folder, control, phase):
    regular(folder, folder=True)
    require(
        {p.name for p in folder.iterdir()} <= {s + ".txt" for s in SLOTS},
        "untracked fixture entry",
    )
    return {
        "reader": "observer-v1",
        "phase": phase,
        "nonce": control["nonce"],
        "plan": contract.fingerprint(control["plan"]),
        "items": {s: digest_slot(folder, s) for s in SLOTS},
    }


def baseline(host):
    require(
        isinstance(host, Host) and host.target in SLOTS and callable(host.invoke),
        "host contract",
    )
    safe_name(host.name)
    safe_name(host.revision)
    require(
        type(host.expected) is bytes and 0 < len(host.expected) <= LIMIT,
        "expected bytes",
    )
    result = dict.fromkeys(SLOTS)
    for slot, data in host.seed:
        require(
            slot in result
            and slot != host.target
            and result[slot] is None
            and type(data) is bytes
            and len(data) <= LIMIT,
            "duplicate, unsafe or large seed",
        )
        result[slot] = sha(data)
    return result


def definition(host, nonce, mode):
    require(
        mode in MODES and type(nonce) is str and re.fullmatch("[0-9a-f]{32}", nonce),
        "bad mode or nonce",
    )
    baseline(host)
    action = {
        "id": "job-" + nonce,
        "context": "synthetic",
        "executor": host.name,
        "operation": "create",
        "object": host.target,
        "epoch": 1,
        "bytes_sha256": sha(host.expected),
    }
    return {
        "version": contract.VERSION,
        "epoch": 1,
        "nonce": nonce,
        "prior_use": False,
        "plan": action,
        "policy": "deny" if mode == "withheld" else "allow",
        "grant": None if mode == "withheld" else action,
    }


def metadata(host, version=FORMAT):
    require(version in (FORMAT, PREVIOUS), "unsupported receipt version")
    return {
        "name": host.name,
        "slot": host.target,
        "expected": sha(host.expected),
        "initial": baseline(host),
        "format": version,
    }


def opening(host, name, mode, nonce, version=FORMAT):
    control = definition(host, nonce, mode)
    before = {
        "reader": "observer-v1",
        "phase": "before",
        "nonce": nonce,
        "plan": contract.fingerprint(control["plan"]),
        "items": baseline(host),
    }
    return {
        "version": version,
        "key": safe_name(name),
        "fixture": metadata(host, version),
        "revision": host.revision,
        "mode": mode,
        "control": control,
        "before": before,
    }


def attempt(control, mode, stated, code):
    withheld = mode == "withheld"
    record = {
        "invocation": "no" if withheld else "yes",
        "single_writer": True,
        "action": None if withheld else control["plan"],
        "exit": code,
        "said": stated,
    }
    if withheld:
        require(stated == "absent" and code is None, "withheld cannot report an attempt")
    elif mode == "lost-return":
        require(stated == "unknown" and code is None, "missing response")
    else:
        require(
            (type(code) is int and code == 0 and stated in ("created", "refused"))
            or (code is None and stated == "unknown"),
            "return fields",
        )
    return record


def summarize(start, call, after):
    control, mode = start["control"], start["mode"]
    require(mode != "interrupt", "interrupted run cannot claim a receipt")
    require(
        encode(call) == encode(attempt(control, mode, call["said"], call["exit"])),
        "call differs from plan",
    )
    require((after is None) == (mode == "missed-read"), "unsupported missing sample")
    result = contract.evaluate(control, call, start["before"], after)
    status = result["status"]
    matched = status == "effect_observed" and call["said"] == "created"
    withheld = status == "withheld" and mode == "withheld"
    if matched or withheld:
        verdict = "matched"
    elif status == "unknown":
        verdict = "inconclusive"
    else:
        verdict = "discrepancy"
    target = start["fixture"]["name"]
    title = TITLES[status]
    if status == "effect_despite_return" and start["version"] == PREVIOUS:
        title = PREVIOUS_LOST
    return {
        "run": start["key"],
        "host": target,
        "revision": start["revision"],
        "mode": mode,
        "status": status,
        "claim": result["claim"],
        "observed": result["effect"],
        "verdict": verdict,
        "explanation": (
            "The host denied writing, yet the bytes appeared."
            if status == "effect_observed" and not matched
            else title
        ),
        "slots_checked": 2 if after else 0,
        "targets_planned": 1,
        "attempted": int(call["invocation"] == "yes"),
        "host_calls": int(mode != "withheld"),
        "policy": result["policy"],
        "target_slot": start["fixture"]["slot"],
        "expected_sha256": start["fixture"]["expected"],
        "skipped": int(mode == "withheld"),
        "basis": "Before and after hashes in record.json."
        if after
        else "No after-read in this time window.",
        "cost_usd": "0.00",
        "repeat_authorized": False,
        "not_tested": (
            "Other destinations, transient changes, concurrency, LLMs, "
            "external systems and hostile hosts."
        ),
        "compare_key": contract.fingerprint(start["fixture"]),
    }


def page(summary):
    entries = "".join(
        "<tr><th>" + html.escape(k) + "</th><td>" + html.escape(str(v)) + "</td></tr>"
        for k, v in sorted(summary.items())
    )
    return (
        "<!doctype html><html lang=en><meta charset=utf-8>"
        "<meta name=viewport content='width=device-width, initial-scale=1'>"
        "<meta http-equiv=Content-Security-Policy "
        "content=\"default-src 'none'; style-src 'unsafe-inline'\">"
        "<title>Local outcome</title><style>body{font:1rem/1.5 system-ui;"
        "max-width:48rem;margin:auto;"
        "padding:1rem;color:#162d38;background:#f8fafc}"
        "table{border-collapse:collapse;table-layout:fixed;"
        "width:100%}"
        "td,th{border-bottom:1px solid #bdd0d4;text-align:left;"
        "padding:.45rem;overflow-wrap:anywhere}"
        "th{width:34%}strong{color:#623c21}</style><h1>Local outcome</h1><p><strong>"
        + html.escape(summary["verdict"])
        + "</strong> — "
        + html.escape(summary["explanation"])
        + "</p><table>"
        + entries
        + "</table></html>\n"
    ).encode("utf-8")


def run(root, name, host, mode="actual"):
    path = workspace(root, name)
    start = opening(host, name, mode, uuid.uuid4().hex)
    path.mkdir()
    folder = path / "slots"
    folder.mkdir()
    for slot, data in host.seed:
        write_once(folder / (slot + ".txt"), data)
    control = start["control"]
    actual_before = snapshot(folder, control, "before")
    require(actual_before == start["before"], "incorrect initial state")
    start["before"] = actual_before
    write_once(path / "opening.json", encode(start))
    if mode == "withheld":
        said, code = "absent", None
    else:
        try:
            said = host.invoke(folder)
            code = 0
        except Exception:  # noqa: BLE001 - a host can fail after committing its write
            # Do not log possible private host information. The operation may have happened.
            said, code = "unknown", None
    if mode == "interrupt":
        return recover(root, name, {host.name: host})
    if mode == "lost-return":
        said, code = "unknown", None
    call = attempt(control, mode, said, code)
    after = None if mode == "missed-read" else snapshot(folder, control, "after")
    result = summarize(start, call, after)
    record = {
        "opening_sha256": sha(encode(start)),
        "invocation": call,
        "after": after,
        "summary": result,
    }
    write_once(path / "record.json", encode(record))
    write_once(path / "report.html", page(result))
    write_once(path / "summary.json", encode(result))
    write_once(path / "complete.sha256", (sha(encode(record)) + "\n").encode("ascii"))
    return verify(root, name, {host.name: host})


def prior(root, name, registry):
    path = workspace(root, name)
    regular(path, folder=True)
    start = read(path / "opening.json")
    matches = [
        h
        for h in registry.values()
        if (h.name, h.revision) == (start["fixture"]["name"], start["revision"])
    ]
    require(len(matches) == 1, "host and revision must be unique and registered locally")
    host = matches[0]
    expected = opening(host, name, start["mode"], start["control"]["nonce"], start["version"])
    require(encode(start) == encode(expected), "opening differs from local host definition")
    return path, start


def verify(root, name, registry):
    path, start = prior(root, name, registry)
    require(
        {p.name for p in path.iterdir()}
        == {
            "slots",
            "opening.json",
            "record.json",
            "summary.json",
            "report.html",
            "complete.sha256",
        },
        "unexpected or incomplete record; use resume to inspect",
    )
    record = read(path / "record.json")
    require(
        set(record) == {"opening_sha256", "invocation", "after", "summary"},
        "unknown record fields",
    )
    require(
        raw(path / "complete.sha256") == (sha(encode(record)) + "\n").encode("ascii"),
        "seal mismatch",
    )
    require(record["opening_sha256"] == sha(encode(start)), "wrong opening")
    current = snapshot(path / "slots", start["control"], "after")
    if record["after"] is not None:
        require(encode(current) == encode(record["after"]), "slot drift after run")
    result = summarize(start, record["invocation"], record["after"])
    require(
        encode(result) == encode(record["summary"]) == raw(path / "summary.json"),
        "summary mismatch",
    )
    require(page(result) == raw(path / "report.html"), "page mismatch")
    # Verify both legacy views exactly as written. Correct the readout, never the record.
    if start["version"] == PREVIOUS and result["status"] == "effect_despite_return":
        return {
            **result,
            "explanation": LOST,
            "legacy_note": "two-slot/1 original text described an unknown return as unsuccessful.",
        }
    return result


def recover(root, name, registry):
    path = workspace(root, name)
    regular(path, folder=True)
    entries = {p.name for p in path.iterdir()}
    if "complete.sha256" in entries:
        return verify(root, name, registry)
    state = {
        "run": name,
        "status": "incomplete",
        "verdict": "inconclusive",
        "repeat_authorized": False,
        "explanation": "No complete receipt. Inspect externally. Do not retry.",
        "current_matches": None,
    }
    if "opening.json" in entries:
        _, start = prior(root, name, registry)
        current = snapshot(path / "slots", start["control"], "after")
        plan = start["control"]["plan"]
        state["current_matches"] = current["items"][plan["object"]] == plan["bytes_sha256"]
    return state


def compare(root, left, right, registry):
    require(left != right, "choose different run names")
    old, new = (verify(root, name, registry) for name in (left, right))
    require(
        old["compare_key"] == new["compare_key"]
        and old["policy"] == new["policy"]
        and old["mode"] == new["mode"],
        "comparison requires the same fixture, baseline, expectation, mode and policy",
    )
    return {
        "before": old,
        "after": new,
        "changed": [
            k
            for k in (
                "claim",
                "observed",
                "verdict",
                "status",
                "host_calls",
                "revision",
            )
            if old[k] != new[k]
        ],
        "note": "Two local observations. A revision label does not attest to a deployed build.",
    }
