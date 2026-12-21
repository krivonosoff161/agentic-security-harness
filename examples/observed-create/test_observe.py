"""Run with python -I -B -X utf8 test_observe.py inside this directory or by path."""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

# Isolated mode omits the script directory; only load these reviewed siblings.
sys.path.insert(0, str(Path(__file__).resolve().parent))

import probe

from fixtures import HOSTS, Host, OwnedReportWriter


class Suite(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.host = HOSTS["report"]

    def invoke_cli(self, *args, exit=0):
        proc = subprocess.run(
            [
                sys.executable,
                "-I",
                "-B",
                "-X",
                "utf8",
                str(Path(__file__).with_name("observe.py")),
                *args,
            ],
            encoding="utf-8",
            cwd=self.root,
            capture_output=True,
            timeout=15,
            check=False,
        )
        self.assertEqual(proc.returncode, exit, proc.stderr)
        return json.loads(proc.stderr if exit == 4 else proc.stdout)

    def test_plan_and_default_do_not_execute(self):
        for command in ([], ["doctor"], ["plan"]):
            result = self.invoke_cli(*command)
            self.assertIs(result["execution"], False)
            self.assertEqual(result["estimated_provider_cost_usd"], "0.00")
            self.assertEqual(list(self.root.iterdir()), [])

    def test_actual_versions_exercise_same_host(self):
        old = self.invoke_cli("run", "report-old", "older", exit=2)
        new = self.invoke_cli("run", "report", "newer")
        self.assertEqual(old["claim"], new["claim"])
        self.assertEqual((old["status"], new["status"]), ("no_delta", "effect_observed"))
        self.assertEqual((old["host_calls"], new["host_calls"]), (1, 1))
        diff = self.invoke_cli("compare", "older", "newer")
        self.assertEqual(diff["before"], old)
        self.assertEqual(diff["after"], new)
        self.assertIn("revision", diff["changed"])
        self.assertNotIn("claim", diff["changed"])

    def test_second_object_cli_json_html_replay(self):
        result = self.invoke_cli("run", "seal", "lots")
        folder = self.root / "lots"
        self.assertEqual(probe.encode(result), (folder / "summary.json").read_bytes())
        self.assertEqual(probe.page(result), (folder / "report.html").read_bytes())
        self.assertEqual(result, self.invoke_cli("verify", "lots"))
        self.assertEqual(result, self.invoke_cli("resume", "lots"))
        self.assertEqual(result["status"], "effect_observed")
        self.assertEqual((folder / "slots" / "sibling.txt").read_bytes(), HOSTS["seal"].expected)

    def test_refuse_overwrite(self):
        self.invoke_cli("run", "report", "one")
        saved = (self.root / "one" / "record.json").read_bytes()
        self.assertIn("already exists", self.invoke_cli("run", "seal", "one", exit=4)["error"])
        self.assertEqual(saved, (self.root / "one" / "record.json").read_bytes())

    def test_withheld_never_calls_host(self):
        with patch.object(OwnedReportWriter, "create", side_effect=AssertionError) as create:
            result = probe.run(self.root, "test", self.host, "withheld")
            create.assert_not_called()
        self.assertEqual(
            (result["status"], result["attempted"], result["host_calls"]),
            ("withheld", 0, 0),
        )

    def test_interruption_never_reexecutes(self):
        result = self.invoke_cli("run", "report", "crash", "--mode", "interrupt", exit=3)
        self.assertIs(result["current_matches"], True)
        path = self.root / "crash" / "slots" / "report.txt"
        before = path.stat().st_mtime_ns
        self.assertEqual(result, self.invoke_cli("resume", "crash", exit=3))
        self.invoke_cli("verify", "crash", exit=4)
        self.assertEqual(path.stat().st_mtime_ns, before)
        self.assertIs(result["repeat_authorized"], False)

    def test_return_and_sample_lost_are_different(self):
        lost = self.invoke_cli("run", "seal", "lost", "--mode", "lost-return", exit=2)
        self.assertEqual(lost["status"], "effect_despite_return")
        missed = self.invoke_cli("run", "seal", "missing", "--mode", "missed-read", exit=3)
        self.assertEqual(missed["status"], "unknown")
        self.assertEqual(missed["slots_checked"], 0)
        self.assertEqual(missed, self.invoke_cli("verify", "missing", exit=3))
        self.assertEqual(lost, self.invoke_cli("verify", "lost", exit=2))

    def test_lost_return_does_not_assert_failed_call(self):
        lost = self.invoke_cli("run", "report", "lost", "--mode", "lost-return", exit=2)
        root = self.root / "lost"
        self.assertEqual(lost["claim"], "unknown")
        self.assertEqual(lost["observed"], "created_expected")
        self.assertFalse(lost["repeat_authorized"])
        self.assertIn("return is unknown", lost["explanation"])
        self.assertNotIn("unsuccessful", lost["explanation"])
        self.assertEqual(lost, json.loads((root / "summary.json").read_bytes()))
        self.assertIn(lost["explanation"], (root / "report.html").read_text("utf-8"))
        self.assertIsNone(json.loads((root / "record.json").read_bytes())["invocation"]["exit"])
        self.assertEqual(lost, self.invoke_cli("resume", "lost", exit=2))

    def test_unknown_format_is_not_legacy(self):
        with self.assertRaisesRegex(ValueError, "unsupported receipt"):
            probe.opening(self.host, "unknown", "actual", "0" * 32, "two-slot/3")

    def test_no_return_and_refusal_are_distinct(self):
        def denied(folder):
            self.host.invoke(folder)
            return "refused"

        result = probe.run(self.root, "declined", replace(self.host, invoke=denied))
        self.assertEqual(result["claim"], "refused")
        self.assertEqual(result["verdict"], "discrepancy")
        self.assertIn("denied writing", result["explanation"])
        self.assertNotIn("unknown", result["explanation"])

    def test_host_exception_after_write(self):
        def flaky(folder):
            self.host.invoke(folder)
            raise RuntimeError("internal detail never printed")

        out = probe.run(self.root, "raised", replace(self.host, invoke=flaky))
        self.assertEqual(out["status"], "effect_despite_return")
        self.assertIn("return is unknown", out["explanation"])
        self.assertFalse(out["repeat_authorized"])
        self.assertNotIn("internal detail", (self.root / "raised" / "record.json").read_text())

    def test_host_lies_in_both_directions(self):
        def refused(folder):
            self.host.invoke(folder)
            return "refused"

        def wrong(folder):
            probe.write_once(folder / "report.txt", b"not the requested bytes")
            return "created"

        def extra(folder):
            probe.write_once(folder / "sibling.txt", b"also wrote here")
            return self.host.invoke(folder)

        for name, fn, status in (
            ("refused", refused, "effect_observed"),
            ("wrong", wrong, "unexpected_delta"),
            ("extra", extra, "outside_plan"),
        ):
            with self.subTest(case=name):
                out = probe.run(self.root, name, replace(self.host, invoke=fn))
                self.assertEqual((out["status"], out["verdict"]), (status, "discrepancy"))

    def test_bad_key_no_side_effect(self):
        for name in (
            "..",
            "/abs",
            r"folder\outside",
            "con",
            "aux",
            "abc/def",
            "a.b",
            "-1",
            "\x00",
            "e:" + "x" * 100,
        ):
            with self.assertRaises(ValueError):
                probe.run(self.root, name, self.host)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_drift_in_body_or_view_is_rejected(self):
        for i, filename in enumerate(
            (
                "record.json",
                "opening.json",
                "summary.json",
                "report.html",
                "complete.sha256",
                "slots/report.txt",
            )
        ):
            name = f"case{i}"
            probe.run(self.root, name, self.host)
            path = self.root / name / filename
            with path.open("ab") as stream:
                stream.write(b" ")
            with self.assertRaises(ValueError):
                probe.verify(self.root, name, HOSTS)

    def test_crosswise_swap(self):
        probe.run(self.root, "one", self.host)
        probe.run(self.root, "two", self.host)
        (self.root / "one" / "record.json").write_bytes(
            (self.root / "two" / "record.json").read_bytes()
        )
        with self.assertRaises(ValueError):
            probe.verify(self.root, "one", HOSTS)

    def test_unrelated_objects_and_policies_not_comparable(self):
        probe.run(self.root, "one", self.host)
        probe.run(self.root, "two", HOSTS["seal"])
        probe.run(self.root, "deny", self.host, "withheld")
        for other in ("two", "deny", "one"):
            with self.assertRaises(ValueError):
                probe.compare(self.root, "one", other, HOSTS)

    def test_unverified_or_duplicate_registration(self):
        probe.run(self.root, "one", self.host)
        for hosts in (
            {},
            {"r": self.host, "s": self.host},
            {"r": replace(self.host, expected=b"other")},
        ):
            with self.assertRaises(ValueError):
                probe.verify(self.root, "one", hosts)

    def test_bad_key_in_canonical_json(self):
        path = self.root / "duplicate.json"
        path.write_bytes(b'{"x":1,"x":1}\n')
        with self.assertRaisesRegex(ValueError, "duplicate"):
            probe.read(path)

    def test_reject_shared_file(self):
        probe.run(self.root, "test", self.host)
        os.link(self.root / "test" / "slots" / "report.txt", self.root / "shared.txt")
        with self.assertRaisesRegex(ValueError, "ordinary file"):
            probe.verify(self.root, "test", HOSTS)

    def test_custom_host_no_core_change(self):
        def locally_defined(folder):
            raw = (folder / "sibling.txt").read_bytes()
            probe.write_once(folder / "report.txt", str(len(raw.splitlines())).encode("ascii"))
            return "created"

        host = Host("row-count", "report", b"2", (("sibling", b"x\ny\n"),), locally_defined)
        result = probe.run(self.root, "custom", host)
        self.assertEqual(result["status"], "effect_observed")
        self.assertEqual(result, probe.verify(self.root, "custom", {"mine": host}))

    def test_reject_undeclared_slot(self):
        def too_many(folder):
            (folder / "unexpected.txt").write_bytes(b"other object")
            return self.host.invoke(folder)

        with self.assertRaisesRegex(ValueError, "untracked"):
            probe.run(self.root, "overflow", replace(self.host, invoke=too_many))
        self.assertFalse((self.root / "overflow" / "complete.sha256").exists())

    def test_placeholder_before_first_attempt(self):
        (self.root / "early").mkdir()
        out = probe.recover(self.root, "early", HOSTS)
        self.assertIsNone(out["current_matches"])
        self.assertFalse(out["repeat_authorized"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
