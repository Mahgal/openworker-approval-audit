# openworker-approval-audit

![openworker-approval-audit demo](demo.png)

**Score your OpenWorker agent's approval and sandbox policy 0–100 and get the exact fix for every hole — in 0.063 seconds (median of 7 `--demo` runs, measured 2026-12-07).** It catches the config mistakes that turn a helpful coworker into a liability: a shell tool that runs without approval, the sandbox switched off, egress with no allowlist, a `*` rule that approves everything, `rm -rf` on auto-approve, and read-only tools treated the same as mutating ones.

## Why now

andrewyng/openworker — Andrew Ng's team's open-source desktop AI coworker and agent harness — was released today, 2026-12-07, and gained 427 stars on its first day. It ships approval and sandboxing built in, which means the safety of every install now depends on a policy file most people will copy from a README and never read again. This tool reads that policy file and tells you, before the next agent session, whether a dangerous action would actually be stopped.

This is not an MCP server scanner: mcp-config-risk-scan audits *what servers are installed* in an MCP client; this audits *whether dangerous actions are stopped before they run* in an agent harness.

## Quick start (30 seconds, zero setup)

```bash
git clone https://github.com/Mahgal/openworker-approval-audit.git
cd openworker-approval-audit
python3 openworker_approval_audit.py --demo
python3 openworker_approval_audit.py examples/bad-config.json
python3 openworker_approval_audit.py path/to/your-agent-config.json
python3 openworker_approval_audit.py path/to/your-agent-config.yaml --json
```

Python 3.9+, standard library only. JSON, JSONC (comments, trailing commas), and a minimal YAML subset (mappings, lists, scalars, nested indentation — hand-written parser, stdlib has no YAML) are all accepted. The tool never runs a tool, never connects anywhere, and never prints a secret value.

## Before / after

Before: a policy copied from a setup guide — sandbox off, `*` allowed, `rm -rf` auto-approved, and nobody remembers which line does what. After: one table, one score, one fix per finding.

Real output of `python3 openworker_approval_audit.py --demo` (captured verbatim to `demo.txt`; the demo exits 1 by design):

```text
openworker-approval-audit  demo config
Rule                       Result Deduct
----------------------------------------
sandbox-enabled            FAIL      -15
no-global-auto-approve     PASS        0
wildcard-allow             FAIL      -15
destructive-auto-approve   FAIL      -15
shell-needs-approval       FAIL      -10
write-needs-approval       PASS        0
network-needs-approval     PASS        0
egress-allowlist           FAIL      -10
readonly-vs-mutating       FAIL       -5
unknown-tool-type          PASS        0
deny-rules-present         FAIL       -5

sandbox-enabled: [critical] sandbox is disabled ("enabled": false)
  fix: set "sandbox": {"enabled": true, "mode": "strict"}
wildcard-allow: [critical] wildcard allow bypasses approval: rule pattern "*" -> allow
  fix: replace "*" with the exact tool or command names that need auto-approval
destructive-auto-approve: [critical] auto-approves destructive commands: rm -rf, git push --force
  fix: remove "rm -rf", "git push --force" from auto-approve; destructive commands must always ask
shell-needs-approval: [high] shell tool runs without approval: shell
  fix: set "requiresApproval": true on every shell tool (or list it under approval.requireApproval)
egress-allowlist: [high] egress is enabled but no allowlist is set — any host is reachable
  fix: add an egress allowlist, e.g. "egress": {"enabled": true, "allowlist": ["api.example.com"]}
readonly-vs-mutating: [medium] read-only and mutating tools share the same approval treatment
  fix: mark read-only tools with "readOnly": true and require approval for every mutating tool
deny-rules-present: [low] no deny rules — nothing is explicitly blocked
  fix: add deny rules for destructive patterns, e.g. {"pattern": "rm -rf", "action": "deny"}

Score: 25/100 (F) — 3 critical, 2 high, 1 medium, 1 low finding(s).
Fix the critical and high findings before letting the agent run unsupervised.
```

Exit codes: `0` when no critical or high finding is present, `1` when one is, `2` on unreadable or malformed input. `examples/good-config.json` scores 100/100 and exits 0 — use it as a starting point for your own policy.

Honest boundary: this audits the policy file, not the harness code. A perfect score means the policy asks before dangerous actions; it cannot prove the harness enforces the policy correctly. Missing keys are treated as fail-closed (an unconfigured sandbox counts as off), because a policy that says nothing is a policy that stops nothing.

## Tests

```bash
python3 tests/test_openworker_approval_audit.py   # 58/58, stdlib only
```

Covers the demo score and exit codes, the bundled good/bad examples, malformed JSON, missing files, empty configs, wildcard boundaries (`*` vs `**` vs `shell-*`), destructive-command variants (`rm -rf`, `git push -f`, `git push --force-with-lease` correctly passing), unknown tool types, sandbox on/off/missing/unknown, global auto-approve modes, egress allowlists, read-only vs mutating distinction, and the hand-written YAML parser (nested mappings, lists of mappings, scalars, comments, flow lists, tab-indent and malformed-input errors).

## License

MIT
