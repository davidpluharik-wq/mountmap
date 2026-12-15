from __future__ import annotations

import contextlib
import io
import json
import os
import unittest

from mountmap import __version__
from mountmap.cli import main

DEMO_ROOT = os.path.join(os.path.dirname(__file__), "..", "examples", "demo-root")


def run(*args):
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(list(args))
        except SystemExit as exc:
            code = exc.code if isinstance(exc.code, int) else 2
    return code, out.getvalue(), err.getvalue()


class DemoTextTests(unittest.TestCase):
    def test_audit_demo(self):
        code, out, _ = run("--root", DEMO_ROOT, "--no-color", "audit")
        self.assertEqual(code, 1)
        self.assertIn("mount audit  " + DEMO_ROOT, out)
        self.assertIn("score: 52/100  errors: 2  warnings: 8", out)
        self.assertIn("error findings: 2", out)
        self.assertIn("duplicate-target", out)
        self.assertIn("dangling-automount", out)
        self.assertNotIn("\x1b[", out)

    def test_list_demo(self):
        code, out, _ = run("--root", DEMO_ROOT, "list")
        self.assertEqual(code, 0)
        self.assertIn("mount list  " + DEMO_ROOT, out)
        self.assertIn("TARGET", out)
        self.assertIn("/etc/systemd/system/archive.mount", out)
        data_lines = [line for line in out.splitlines() if line.startswith("/data")]
        self.assertEqual(len(data_lines), 2)
        self.assertIn("/etc/fstab:3", data_lines[0])
        self.assertIn("/etc/systemd/system/data.mount", data_lines[1])
        self.assertNotIn("/scratch", out)

    def test_explain_demo(self):
        code, out, _ = run("--root", DEMO_ROOT, "--no-color", "explain", "/srv/archive")
        self.assertEqual(code, 0)
        self.assertIn("mount explain  /srv/archive", out)
        self.assertIn("definitions: 1", out)
        self.assertIn("automount: yes  /etc/systemd/system/archive.automount", out)
        self.assertIn("findings: 1 (1 error, 0 warning)", out)
        self.assertIn("mountpoint-missing", out)

    def test_explain_duplicate_demo(self):
        code, out, _ = run("--root", DEMO_ROOT, "--no-color", "explain", "/data")
        self.assertEqual(code, 0)
        self.assertIn("definitions: 2", out)
        self.assertIn("duplicate-target", out)
        self.assertIn("automount: no", out)

    def test_default_command_is_audit(self):
        code_a, out_a, _ = run("--root", DEMO_ROOT, "--no-color")
        code_b, out_b, _ = run("--root", DEMO_ROOT, "--no-color", "audit")
        self.assertEqual((code_a, out_a), (code_b, out_b))

    def test_fail_on_never(self):
        code, out, _ = run("--root", DEMO_ROOT, "--fail-on", "never", "audit")
        self.assertEqual(code, 0)
        self.assertIn("error findings: 2", out)

    def test_global_options_after_subcommand(self):
        code_a, out_a, _ = run("--root", DEMO_ROOT, "--no-color", "audit")
        code_b, out_b, _ = run("audit", "--no-color", "--root", DEMO_ROOT)
        self.assertEqual((code_a, out_a), (code_b, out_b))

    def test_root_equals_syntax(self):
        code_a, out_a, _ = run("--root=" + DEMO_ROOT, "--no-color", "list")
        code_b, out_b, _ = run("--root", DEMO_ROOT, "list")
        self.assertEqual((code_a, out_a), (code_b, out_b))

    def test_no_color_when_not_a_tty(self):
        code, out, _ = run("--root", DEMO_ROOT, "audit")
        self.assertEqual(code, 1)
        self.assertNotIn("\x1b[", out)


class JsonTests(unittest.TestCase):
    def test_audit_json(self):
        code, out, _ = run("--root", DEMO_ROOT, "--json", "audit")
        self.assertEqual(code, 1)
        payload = json.loads(out)
        self.assertEqual(payload["command"], "audit")
        self.assertEqual(payload["version"], __version__)
        self.assertEqual(payload["root"], DEMO_ROOT)
        self.assertEqual(payload["score"], 52)
        self.assertEqual(payload["summary"]["errors"], 2)
        self.assertEqual(payload["summary"]["warnings"], 8)
        self.assertEqual(payload["summary"]["mounts"], 7)
        self.assertEqual(payload["summary"]["definitions"], 8)
        self.assertEqual(payload["summary"]["automount_units"], 3)
        codes = {finding["code"] for finding in payload["findings"]}
        self.assertIn("duplicate-target", codes)
        self.assertIn("network-mount-blocking", codes)
        self.assertEqual(len(payload["mounts"]), 7)
        data = [m for m in payload["mounts"] if m["target"] == "/data"][0]
        self.assertEqual(len(data["definitions"]), 2)
        self.assertTrue(data["automount"] is False)

    def test_list_json_has_mounts_without_findings(self):
        code, out, _ = run("--root", DEMO_ROOT, "--json", "list")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["command"], "list")
        self.assertNotIn("findings", payload)
        self.assertEqual(len(payload["mounts"]), 7)

    def test_explain_json_filters_findings(self):
        code, out, _ = run("--root", DEMO_ROOT, "explain", "/srv/archive", "--json")
        self.assertEqual(code, 0)
        payload = json.loads(out)
        self.assertEqual(payload["command"], "explain")
        self.assertEqual(payload["target"], "/srv/archive")
        self.assertNotIn("mounts", payload)
        self.assertEqual(payload["mount"]["target"], "/srv/archive")
        self.assertTrue(payload["mount"]["automount"])
        self.assertEqual([f["code"] for f in payload["findings"]], ["mountpoint-missing"])

    def test_json_fail_on_never_returns_zero(self):
        code, _out, _ = run("--root", DEMO_ROOT, "--json", "--fail-on", "never")
        self.assertEqual(code, 0)


class ErrorAndUsageTests(unittest.TestCase):
    def test_version(self):
        code, out, _ = run("--version")
        self.assertEqual(code, 0)
        self.assertEqual(out.strip(), "mountmap {}".format(__version__))

    def test_missing_root_exits_two(self):
        code, out, err = run("--root", "/nonexistent/mountmap-root", "audit")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("mountmap: root does not exist", err)

    def test_file_root_exits_two(self):
        target = os.path.join(DEMO_ROOT, "etc", "fstab")
        code, out, err = run("--root", target)
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("mountmap: root is not a directory", err)

    def test_explain_unknown_target_exits_two(self):
        code, out, err = run("--root", DEMO_ROOT, "explain", "/nope")
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("mountmap: no mount is defined for /nope", err)

    def test_usage_errors_exit_two(self):
        cases = (
            ("nonsense",),
            ("--root", DEMO_ROOT, "explain"),
            ("--fail-on", "sometimes", "audit"),
            ("--root",),
        )
        for args in cases:
            with self.subTest(args=args):
                code, _out, err = run(*args)
                self.assertEqual(code, 2)
                self.assertIn("usage:", err)

    def test_unknown_option_after_subcommand(self):
        code, _out, err = run("list", "--bogus")
        self.assertEqual(code, 2)
        self.assertIn("usage:", err)


if __name__ == "__main__":
    unittest.main()
