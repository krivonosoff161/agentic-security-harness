"""Audit one fresh, synthetic operation. Reads are the default, runs are explicit."""

import argparse
import json
import sys
from pathlib import Path

# Isolated mode omits the script directory; only load these reviewed siblings.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import probe

from fixtures import HOSTS


def main(registry=None):
    hosts = HOSTS if registry is None else registry
    cli = argparse.ArgumentParser(description=__doc__)
    sub = cli.add_subparsers(dest="action")
    sub.add_parser("doctor")
    sub.add_parser("plan")
    create = sub.add_parser("run")
    create.add_argument("host", choices=list(hosts))
    create.add_argument("name")
    create.add_argument("--mode", choices=probe.MODES, default="actual")
    for action in ("verify", "resume"):
        sub.add_parser(action).add_argument("name")
    diff = sub.add_parser("compare")
    diff.add_argument("left")
    diff.add_argument("right")
    args = cli.parse_args()
    root = Path.cwd()
    if args.action in (None, "doctor", "plan"):
        result = {
            "format": probe.FORMAT,
            "python": sys.version.split()[0],
            "offline": True,
            "execution": False,
            "estimated_provider_cost_usd": "0.00",
            "slots": list(probe.SLOTS),
            "fixtures": [
                dict(probe.metadata(h), key=k, revision=h.revision) for k, h in hosts.items()
            ],
            "limits": (
                "One trusted caller, two slots in a new directory. "
                "No network, model or global coverage."
            ),
            "new_directory": "a new name under the current trusted directory; reuse is refused",
        }
    elif args.action == "run":
        result = probe.run(root, args.name, hosts[args.host], args.mode)
    elif args.action == "compare":
        result = probe.compare(root, args.left, args.right, hosts)
    elif args.action == "verify":
        result = probe.verify(root, args.name, hosts)
    else:
        result = probe.recover(root, args.name, hosts)
    print(probe.encode(result).decode("ascii"), end="")
    return {"discrepancy": 2, "inconclusive": 3}.get(result.get("verdict"), 0)


def entry(registry=None):
    try:
        return main(registry)
    except FileExistsError:
        message = "run name already exists; use verify or resume, never overwrite"
    except FileNotFoundError:
        message = "record missing; check the current folder and run name"
    except (
        OSError,
        KeyError,
        TypeError,
        RecursionError,
        UnicodeError,
        json.JSONDecodeError,
    ):
        message = "inaccessible or malformed local record"
    except ValueError as exc:
        message = str(exc)[:140]
    print(json.dumps({"error": message, "repeat_authorized": False}), file=sys.stderr)
    return 4


if __name__ == "__main__":
    sys.exit(entry())
