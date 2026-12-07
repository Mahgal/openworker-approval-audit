#!/usr/bin/env python3
"""Tests for openworker_approval_audit (stdlib unittest only)."""
import io
import json
import sys
import unittest
from contextlib import redirect_stdout
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import openworker_approval_audit as oaa

ROOT = Path(__file__).resolve().parent.parent


def audit(config):
    return oaa.audit_config(config, "test")


def failing_codes(result):
    return [r["code"] for r in result["rules"] if r["result"] == "FAIL"]


def run_main(argv):
    buf = io.StringIO()
    with redirect_stdout(buf):
        code = oaa.main(argv)
    return code, buf.getvalue()


def base_config(**overrides):
    config = {
        "sandbox": {"enabled": True, "mode": "strict"},
        "approval": {"mode": "ask", "rules": [{"pattern": "rm -rf", "action": "deny"}]},
        "egress": {"enabled": True, "allowlist": ["api.example.com"]},
        "tools": [
            {"name": "shell", "kind": "shell", "requiresApproval": True},
            {"name": "write_file", "kind": "filesystem-write", "requiresApproval": True},
            {"name": "fetch", "kind": "network", "requiresApproval": True},
            {"name": "read_file", "kind": "filesystem-read", "readOnly": True, "requiresApproval": False},
        ],
    }
    config.update(overrides)
    return config


class TestDemoAndExamples(unittest.TestCase):
    def test_demo_scores_25_with_seven_findings(self):
        result = audit(oaa.DEMO_CONFIG)
        self.assertEqual(result["score"], 25)
        self.assertEqual(result["grade"], "F")
        fails = [r for r in result["rules"] if r["result"] == "FAIL"]
        self.assertEqual(len(fails), 7)
        severities = sorted(r["severity"] for r in fails)
        self.assertEqual(severities, ["critical", "critical", "critical", "high", "high", "low", "medium"])
        self.assertEqual(failing_codes(result), [
            "sandbox-enabled", "wildcard-allow", "destructive-auto-approve",
            "shell-needs-approval", "egress-allowlist", "readonly-vs-mutating",
            "deny-rules-present",
        ])

    def test_demo_exit_code_is_1(self):
        code, out = run_main(["--demo"])
        self.assertEqual(code, 1)
        self.assertIn("Score: 25/100 (F)", out)

    def test_bad_example_matches_demo(self):
        text = (ROOT / "examples" / "bad-config.json").read_text(encoding="utf-8")
        result = audit(oaa.load_config(text, "bad-config.json"))
        self.assertEqual(result["score"], 25)
        self.assertEqual(failing_codes(result), failing_codes(audit(oaa.DEMO_CONFIG)))

    def test_good_example_scores_100(self):
        text = (ROOT / "examples" / "good-config.json").read_text(encoding="utf-8")
        result = audit(oaa.load_config(text, "good-config.json"))
        self.assertEqual(result["score"], 100)
        self.assertEqual(result["grade"], "A")
        self.assertEqual(failing_codes(result), [])

    def test_good_example_exit_code_is_0(self):
        code, out = run_main([str(ROOT / "examples" / "good-config.json")])
        self.assertEqual(code, 0)
        self.assertIn("Score: 100/100 (A)", out)

    def test_base_config_scores_100(self):
        self.assertEqual(audit(base_config())["score"], 100)


class TestExitCodesAndInputErrors(unittest.TestCase):
    def test_missing_file_exit_2(self):
        code, _ = run_main([str(ROOT / "examples" / "does-not-exist.json")])
        self.assertEqual(code, 2)

    def test_malformed_json_raises(self):
        with self.assertRaises(json.JSONDecodeError):
            oaa.load_config('{"sandbox": ', "x.json")

    def test_malformed_json_main_exit_2(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            fh.write('{"sandbox": ')
            name = fh.name
        try:
            code, _ = run_main([name])
            self.assertEqual(code, 2)
        finally:
            Path(name).unlink()

    def test_empty_config_scores_80(self):
        result = audit({})
        self.assertEqual(result["score"], 80)
        self.assertEqual(failing_codes(result), ["sandbox-enabled", "deny-rules-present"])

    def test_empty_file_is_error(self):
        with self.assertRaises(ValueError):
            oaa.load_config("", "x.json")

    def test_top_level_list_is_error(self):
        with self.assertRaises(ValueError):
            oaa.load_config("[1, 2]", "x.json")

    def test_no_args_exit_2(self):
        code, _ = run_main([])
        self.assertEqual(code, 2)


class TestSandbox(unittest.TestCase):
    def test_sandbox_enabled_true_passes(self):
        self.assertNotIn("sandbox-enabled", failing_codes(audit(base_config(sandbox=True))))

    def test_sandbox_false_fails_critical(self):
        result = audit(base_config(sandbox=False))
        item = [r for r in result["rules"] if r["code"] == "sandbox-enabled"][0]
        self.assertEqual(item["result"], "FAIL")
        self.assertEqual(item["severity"], "critical")
        self.assertEqual(item["points"], 15)

    def test_sandbox_string_disabled_fails(self):
        self.assertIn("sandbox-enabled", failing_codes(audit(base_config(sandbox="disabled"))))

    def test_sandbox_mode_off_fails(self):
        self.assertIn("sandbox-enabled",
                      failing_codes(audit(base_config(sandbox={"enabled": False, "mode": "off"}))))

    def test_sandbox_unknown_mode_is_medium(self):
        result = audit(base_config(sandbox={"mode": "custom-weird"}))
        item = [r for r in result["rules"] if r["code"] == "sandbox-enabled"][0]
        self.assertEqual(item["result"], "FAIL")
        self.assertEqual(item["severity"], "medium")
        self.assertEqual(item["points"], 10)


class TestGlobalAutoApprove(unittest.TestCase):
    def test_mode_yolo_fails(self):
        config = base_config()
        config["approval"]["mode"] = "yolo"
        self.assertIn("no-global-auto-approve", failing_codes(audit(config)))

    def test_mode_auto_fails(self):
        config = base_config()
        config["approval"]["mode"] = "auto"
        self.assertIn("no-global-auto-approve", failing_codes(audit(config)))

    def test_dangerously_skip_permissions_fails(self):
        config = base_config()
        config["dangerouslySkipPermissions"] = True
        self.assertIn("no-global-auto-approve", failing_codes(audit(config)))

    def test_mode_ask_passes(self):
        self.assertNotIn("no-global-auto-approve", failing_codes(audit(base_config())))


class TestWildcard(unittest.TestCase):
    def test_double_star_fails(self):
        config = base_config()
        config["approval"]["rules"] = [{"pattern": "**", "action": "allow"}]
        self.assertIn("wildcard-allow", failing_codes(audit(config)))

    def test_star_ask_action_passes(self):
        config = base_config()
        config["approval"]["rules"] = [{"pattern": "*", "action": "ask"}]
        self.assertNotIn("wildcard-allow", failing_codes(audit(config)))

    def test_partial_glob_passes(self):
        config = base_config()
        config["approval"]["rules"] = [{"pattern": "shell-*", "action": "allow"}]
        self.assertNotIn("wildcard-allow", failing_codes(audit(config)))

    def test_autoapprove_star_fails(self):
        config = base_config()
        config["approval"]["autoApprove"] = ["*"]
        self.assertIn("wildcard-allow", failing_codes(audit(config)))


class TestDestructive(unittest.TestCase):
    def test_rm_rf_fails(self):
        config = base_config()
        config["approval"]["autoApprove"] = ["rm -rf /tmp/old"]
        self.assertIn("destructive-auto-approve", failing_codes(audit(config)))

    def test_git_push_force_fails(self):
        config = base_config()
        config["approval"]["autoApprove"] = ["git push -f"]
        self.assertIn("destructive-auto-approve", failing_codes(audit(config)))

    def test_force_with_lease_passes(self):
        config = base_config()
        config["approval"]["autoApprove"] = ["git push --force-with-lease"]
        self.assertNotIn("destructive-auto-approve", failing_codes(audit(config)))

    def test_safe_git_push_passes(self):
        config = base_config()
        config["approval"]["autoApprove"] = ["git push origin main"]
        self.assertNotIn("destructive-auto-approve", failing_codes(audit(config)))

    def test_plain_rm_passes(self):
        config = base_config()
        config["approval"]["autoApprove"] = ["rm notes.txt"]
        self.assertNotIn("destructive-auto-approve", failing_codes(audit(config)))

    def test_more_destructive_commands(self):
        for cmd in ["git reset --hard", "chmod -R 777 /var", "sudo rm -rf /",
                    "dd if=/dev/zero of=/dev/sda", "mkfs.ext4 /dev/sdb1",
                    "DROP TABLE users", "git clean -fd"]:
            with self.subTest(cmd=cmd):
                config = base_config()
                config["approval"]["autoApprove"] = [cmd]
                self.assertIn("destructive-auto-approve", failing_codes(audit(config)))


class TestTools(unittest.TestCase):
    def test_shell_without_approval_fails(self):
        config = base_config()
        config["tools"][0]["requiresApproval"] = False
        self.assertIn("shell-needs-approval", failing_codes(audit(config)))

    def test_shell_missing_approval_field_fails_closed(self):
        config = base_config()
        del config["tools"][0]["requiresApproval"]
        self.assertIn("shell-needs-approval", failing_codes(audit(config)))

    def test_write_without_approval_fails(self):
        config = base_config()
        config["tools"][1]["requiresApproval"] = False
        self.assertIn("write-needs-approval", failing_codes(audit(config)))

    def test_network_without_approval_fails(self):
        config = base_config()
        config["tools"][2]["requiresApproval"] = False
        self.assertIn("network-needs-approval", failing_codes(audit(config)))

    def test_read_tool_needs_no_approval(self):
        config = base_config()
        config["tools"][3]["requiresApproval"] = False
        self.assertNotIn("shell-needs-approval", failing_codes(audit(config)))

    def test_tool_kind_inferred_from_name(self):
        config = base_config(tools=[{"name": "run_shell_command"}])
        self.assertIn("shell-needs-approval", failing_codes(audit(config)))

    def test_tools_as_mapping(self):
        config = base_config(tools={"shell": {"kind": "shell"}})
        self.assertIn("shell-needs-approval", failing_codes(audit(config)))

    def test_unknown_tool_type_fails_low(self):
        config = base_config()
        config["tools"].append({"name": "frobnicate", "kind": "teleport"})
        result = audit(config)
        item = [r for r in result["rules"] if r["code"] == "unknown-tool-type"][0]
        self.assertEqual(item["result"], "FAIL")
        self.assertEqual(item["severity"], "low")
        self.assertEqual(item["points"], 5)

    def test_uninferrable_tool_name_fails_low(self):
        config = base_config()
        config["tools"].append({"name": "frobnicate"})
        self.assertIn("unknown-tool-type", failing_codes(audit(config)))


class TestEgress(unittest.TestCase):
    def test_egress_disabled_passes(self):
        config = base_config(egress={"enabled": False})
        self.assertNotIn("egress-allowlist", failing_codes(audit(config)))

    def test_egress_wildcard_allowlist_fails(self):
        config = base_config(egress={"enabled": True, "allowlist": ["*"]})
        self.assertIn("egress-allowlist", failing_codes(audit(config)))

    def test_egress_missing_with_network_tool_fails(self):
        config = base_config()
        del config["egress"]
        self.assertIn("egress-allowlist", failing_codes(audit(config)))

    def test_egress_missing_without_network_tool_passes(self):
        config = base_config()
        del config["egress"]
        config["tools"] = [t for t in config["tools"] if t["kind"] != "network"]
        self.assertNotIn("egress-allowlist", failing_codes(audit(config)))


class TestReadonlyVsMutating(unittest.TestCase):
    def test_explicit_readonly_flag_passes(self):
        self.assertNotIn("readonly-vs-mutating", failing_codes(audit(base_config())))

    def test_effective_distinction_passes(self):
        config = base_config()
        del config["tools"][3]["readOnly"]
        self.assertNotIn("readonly-vs-mutating", failing_codes(audit(config)))

    def test_no_distinction_fails(self):
        config = base_config()
        del config["tools"][3]["readOnly"]
        config["tools"][0]["requiresApproval"] = False
        self.assertIn("readonly-vs-mutating", failing_codes(audit(config)))

    def test_no_deny_rules_fails_low(self):
        config = base_config()
        config["approval"]["rules"] = []
        result = audit(config)
        item = [r for r in result["rules"] if r["code"] == "deny-rules-present"][0]
        self.assertEqual(item["result"], "FAIL")
        self.assertEqual(item["severity"], "low")


class TestYamlSubset(unittest.TestCase):
    YAML_BAD = """
# a deliberately bad openworker-style config
agent: openworker
sandbox:
  enabled: false
  mode: off
approval:
  mode: ask
  autoApprove:
    - rm -rf /
    - git push --force
  rules:
    - pattern: "*"
      action: allow
    - pattern: shell
      action: ask
egress:
  enabled: true
  allowlist: []
tools:
  - name: shell
    kind: shell
    requiresApproval: false
  - name: write_file
    kind: filesystem-write
    requiresApproval: true
  - name: fetch
    kind: network
    requiresApproval: true
  - name: read_file
    kind: filesystem-read
    requiresApproval: false
"""

    def test_yaml_bad_config_matches_json_demo(self):
        config = oaa.load_config(self.YAML_BAD, "config.yaml")
        result = audit(config)
        self.assertEqual(result["score"], 25)
        self.assertEqual(failing_codes(result), failing_codes(audit(oaa.DEMO_CONFIG)))

    def test_yaml_scalars_and_comments(self):
        config = oaa.load_config(
            "# comment\nname: \"quoted\"\ncount: 3\nratio: 0.5\nflag: true\nnothing: null\n",
            "x.yaml")
        self.assertEqual(config, {"name": "quoted", "count": 3, "ratio": 0.5,
                                  "flag": True, "nothing": None})

    def test_yaml_flow_list(self):
        config = oaa.load_config("egress:\n  allowlist: [a.example.com, b.example.com]\n", "x.yaml")
        self.assertEqual(config["egress"]["allowlist"], ["a.example.com", "b.example.com"])

    def test_yaml_tab_indent_is_error(self):
        with self.assertRaises(ValueError):
            oaa.load_config("a:\n\tb: 1\n", "x.yaml")

    def test_yaml_bad_line_is_error(self):
        with self.assertRaises(ValueError):
            oaa.load_config("just a bare line\n", "x.yaml")

    def test_yaml_via_main(self):
        import tempfile
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False) as fh:
            fh.write(self.YAML_BAD)
            name = fh.name
        try:
            code, out = run_main([name])
            self.assertEqual(code, 1)
            self.assertIn("Score: 25/100 (F)", out)
        finally:
            Path(name).unlink()


class TestJsoncAndJsonOutput(unittest.TestCase):
    def test_jsonc_comments_and_trailing_commas(self):
        text = '{"sandbox": {"enabled": true,}, // on\n"tools": [],}'
        config = oaa.load_config(text, "x.json")
        self.assertEqual(config["sandbox"]["enabled"], True)

    def test_json_output_is_valid(self):
        code, out = run_main(["--demo", "--json"])
        self.assertEqual(code, 1)
        data = json.loads(out)
        self.assertEqual(data[0]["score"], 25)
        self.assertEqual(len(data[0]["rules"]), 11)

    def test_render_contains_every_rule_and_score(self):
        _, out = run_main(["--demo"])
        for code_name in ("sandbox-enabled", "wildcard-allow", "destructive-auto-approve",
                          "shell-needs-approval", "egress-allowlist",
                          "readonly-vs-mutating", "deny-rules-present"):
            self.assertIn(code_name, out)
        self.assertIn("Score: 25/100 (F)", out)
        self.assertIn("fix:", out)


if __name__ == "__main__":
    unittest.main()
