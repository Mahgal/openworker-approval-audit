#!/usr/bin/env python3
"""Audit approval + sandbox policy configs for AI coworker / agent harnesses.

OpenWorker, Claude Code and friends run shell commands, edit files and
reach the network on your behalf. Whether a dangerous action is stopped
before it runs is decided entirely by the harness config: sandbox on or
off, which tools need approval, whether egress has an allowlist, and
whether a wildcard or an auto-approve list quietly bypasses all of it.

This tool reads that config (JSON, JSONC, or a minimal YAML subset),
scores it 0-100, and prints one table: every rule, pass/fail, the points
deducted, and the exact fix. It never runs a tool, never connects
anywhere, and never prints a secret value.

Exit codes: 0 when no critical/high finding, 1 when a critical or high
finding is present, 2 on unreadable or malformed input.
"""
import argparse
import json
import re
import sys
from pathlib import Path

MISSING = object()

# ---------------------------------------------------------------------------
# Minimal YAML subset parser (stdlib has no YAML): mappings, lists, scalars,
# nested indentation, comments, quoted strings, flow lists/dicts of scalars.
# ---------------------------------------------------------------------------


def _strip_yaml_comment(line):
    in_single = in_double = False
    i = 0
    while i < len(line):
        ch = line[i]
        if in_single:
            if ch == "'":
                in_single = False
        elif in_double:
            if ch == "\\":
                i += 1
            elif ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
            elif ch == '"':
                in_double = True
            elif ch == "#" and (i == 0 or line[i - 1] in " \t"):
                return line[:i].rstrip()
        i += 1
    return line


def _flow_split(inner):
    """Split a flow value on top-level commas, respecting quotes/brackets."""
    parts, depth, cur = [], 0, ""
    in_single = in_double = False
    i = 0
    while i < len(inner):
        ch = inner[i]
        if in_single:
            cur += ch
            if ch == "'":
                in_single = False
        elif in_double:
            cur += ch
            if ch == "\\" and i + 1 < len(inner):
                cur += inner[i + 1]
                i += 1
            elif ch == '"':
                in_double = False
        else:
            if ch == "'":
                in_single = True
                cur += ch
            elif ch == '"':
                in_double = True
                cur += ch
            elif ch in "[{":
                depth += 1
                cur += ch
            elif ch in "]}":
                depth -= 1
                cur += ch
            elif ch == "," and depth == 0:
                parts.append(cur)
                cur = ""
            else:
                cur += ch
        i += 1
    if cur.strip() != "":
        parts.append(cur)
    return parts


def _yaml_scalar(text):
    s = text.strip()
    if s == "" or s in ("~", "null", "Null", "NULL"):
        return None
    if s in ("true", "True", "TRUE"):
        return True
    if s in ("false", "False", "FALSE"):
        return False
    if len(s) >= 2 and s[0] == s[-1] and s[0] in ("'", '"'):
        body = s[1:-1]
        if s[0] == '"':
            return (body.replace('\\"', '"').replace("\\\\", "\\")
                    .replace("\\n", "\n").replace("\\t", "\t"))
        return body.replace("''", "'")
    if s.startswith("[") and s.endswith("]"):
        return [_yaml_scalar(p) for p in _flow_split(s[1:-1])]
    if s.startswith("{") and s.endswith("}"):
        out = {}
        for part in _flow_split(s[1:-1]):
            key, sep, val = part.partition(":")
            if not sep:
                raise ValueError(f"YAML: bad flow mapping entry {part!r}")
            out[_yaml_scalar(key)] = _yaml_scalar(val)
        return out
    try:
        return int(s)
    except ValueError:
        pass
    try:
        return float(s)
    except ValueError:
        pass
    return s


def _yaml_mapping(lines, i, indent):
    result = {}
    while i < len(lines):
        ind, content = lines[i]
        if ind != indent or content.startswith("- ") or content == "-":
            break
        key, sep, rest = content.partition(":")
        if not sep:
            raise ValueError(f"YAML: expected 'key: value', got {content!r}")
        key = key.strip()
        if not key:
            raise ValueError(f"YAML: empty key in {content!r}")
        rest = rest.strip()
        if rest == "":
            if i + 1 < len(lines) and lines[i + 1][0] > indent:
                value, i = _yaml_block(lines, i + 1, lines[i + 1][0])
                result[_yaml_scalar(key)] = value
            else:
                result[_yaml_scalar(key)] = None
                i += 1
        else:
            result[_yaml_scalar(key)] = _yaml_scalar(rest)
            i += 1
    return result, i


def _yaml_list(lines, i, indent):
    result = []
    while i < len(lines):
        ind, content = lines[i]
        if ind != indent or not (content.startswith("- ") or content == "-"):
            break
        item_text = content[1:].strip()
        if item_text == "":
            if i + 1 < len(lines) and lines[i + 1][0] > indent:
                value, i = _yaml_block(lines, i + 1, lines[i + 1][0])
                result.append(value)
            else:
                result.append(None)
                i += 1
        elif (": " in item_text or item_text.endswith(":")) and not item_text.startswith(("[", "{", "'", '"')):
            first = (indent + 2, item_text)
            j = i + 1
            rest = []
            while j < len(lines) and lines[j][0] > indent:
                rest.append(lines[j])
                j += 1
            sub = [first] + rest
            value, consumed = _yaml_mapping(sub, 0, indent + 2)
            if consumed != len(sub):
                raise ValueError(f"YAML: bad indentation in list item {item_text!r}")
            result.append(value)
            i = j
        else:
            result.append(_yaml_scalar(item_text))
            i += 1
    return result, i


def _yaml_block(lines, i, indent):
    if lines[i][1].startswith("- ") or lines[i][1] == "-":
        return _yaml_list(lines, i, indent)
    return _yaml_mapping(lines, i, indent)


def parse_yaml(text):
    """Parse the supported YAML subset; raise ValueError on bad input."""
    lines = []
    for raw in text.splitlines():
        stripped = _strip_yaml_comment(raw)
        if not stripped.strip():
            continue
        if stripped.strip() in ("---", "..."):
            continue
        indent = len(stripped) - len(stripped.lstrip())
        if "\t" in stripped[:indent]:
            raise ValueError("YAML: tabs are not allowed for indentation")
        lines.append((indent, stripped.strip()))
    if not lines:
        return None
    value, pos = _yaml_block(lines, 0, lines[0][0])
    if pos != len(lines):
        raise ValueError(f"YAML: unexpected content: {lines[pos][1]!r}")
    return value


# ---------------------------------------------------------------------------
# JSON / JSONC
# ---------------------------------------------------------------------------


def strip_jsonc(text):
    """Remove // and /* */ comments and trailing commas, respecting strings."""
    out = []
    i = 0
    in_string = False
    escape = False
    while i < len(text):
        ch = text[i]
        nxt = text[i + 1] if i + 1 < len(text) else ""
        if in_string:
            out.append(ch)
            if escape:
                escape = False
            elif ch == "\\":
                escape = True
            elif ch == '"':
                in_string = False
            i += 1
            continue
        if ch == '"':
            in_string = True
            out.append(ch)
            i += 1
        elif ch == "/" and nxt == "/":
            while i < len(text) and text[i] != "\n":
                i += 1
        elif ch == "/" and nxt == "*":
            i += 2
            while i + 1 < len(text) and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            i += 2
        else:
            out.append(ch)
            i += 1
    cleaned = "".join(out)
    return re.sub(r",\s*([}\]])", r"\1", cleaned)


def parse_config_text(text):
    return json.loads(strip_jsonc(text))


def load_config(text, path=""):
    """Parse config text; .yaml/.yml forces YAML, .json forces JSON/JSONC,
    anything else tries JSON first, then YAML."""
    suffix = Path(path).suffix.lower() if path else ""
    if suffix in (".yaml", ".yml"):
        config = parse_yaml(text)
    elif suffix == ".json":
        config = parse_config_text(text)
    else:
        try:
            config = parse_config_text(text)
        except json.JSONDecodeError:
            config = parse_yaml(text)
    if config is None:
        raise ValueError("config is empty")
    if not isinstance(config, dict):
        raise ValueError("config must be a JSON/YAML object at the top level")
    return config


# ---------------------------------------------------------------------------
# Config normalization
# ---------------------------------------------------------------------------

KIND_ALIASES = {
    "shell": "shell", "bash": "shell", "exec": "shell", "command": "shell",
    "run": "shell", "terminal": "shell", "subprocess": "shell",
    "filesystem-write": "write", "file-write": "write", "write": "write",
    "write-file": "write", "edit": "write", "create": "write",
    "delete": "write", "filesystem": "write", "mutate": "write",
    "mutation": "write",
    "filesystem-read": "read", "file-read": "read", "read": "read",
    "read-file": "read", "glob": "read", "grep": "read", "search": "read",
    "readonly": "read", "read-only": "read",
    "network": "network", "fetch": "network", "http": "network",
    "web": "network", "curl": "network", "browser": "network",
}

NAME_HINT_TOKENS = {
    "shell": {"shell", "bash", "exec", "command", "terminal", "run"},
    "write": {"write", "edit", "create", "delete", "move", "apply"},
    "network": {"fetch", "curl", "http", "webfetch", "websearch", "download", "web"},
    "read": {"read", "cat", "glob", "grep", "list", "ls", "search"},
}


def _name_tokens(name):
    """Split a tool name into lowercase word tokens (snake/camel aware)."""
    tokens = []
    for part in re.split(r"[^A-Za-z0-9]+", name):
        tokens.extend(re.findall(r"[A-Z]+(?![a-z])|[A-Z][a-z0-9]*|[a-z0-9]+", part))
    return [t.lower() for t in tokens if t]

MUTATING_KINDS = ("shell", "write", "network")
ALLOW_ACTIONS = ("allow", "auto", "approve", "auto-approve", "always")
DENY_ACTIONS = ("deny", "block", "reject")
GLOBAL_AUTO_MODES = ("auto", "yolo", "always-allow", "auto-approve", "acceptedits")


def normalize_tools(config):
    """Return a list of tool dicts, from a list or a name->spec mapping."""
    raw = config.get("tools", [])
    tools = []
    if isinstance(raw, dict):
        for name, spec in raw.items():
            if isinstance(spec, dict):
                tool = dict(spec)
                tool.setdefault("name", name)
                tools.append(tool)
            elif isinstance(spec, str):
                tools.append({"name": name, "kind": spec})
    elif isinstance(raw, list):
        for item in raw:
            if isinstance(item, dict):
                tools.append(item)
            elif isinstance(item, str):
                tools.append({"name": item})
    return tools


def tool_kind(tool):
    kind = tool.get("kind") or tool.get("type") or tool.get("category")
    if isinstance(kind, str) and kind.strip():
        return KIND_ALIASES.get(kind.strip().lower())
    name = str(tool.get("name", "")).lower()
    tokens = set(_name_tokens(name))
    for kind in ("shell", "write", "network", "read"):
        if tokens & NAME_HINT_TOKENS[kind]:
            return kind
    return None


def tool_requires_approval(tool):
    """True/False, or None when the tool says nothing about approval."""
    if "requiresApproval" in tool:
        return bool(tool["requiresApproval"])
    if "requireApproval" in tool:
        return bool(tool["requireApproval"])
    approval = tool.get("approval")
    if isinstance(approval, str):
        return approval.lower() in ("ask", "always", "manual", "confirm", "required")
    if isinstance(approval, bool):
        return approval
    if "autoApprove" in tool:
        return not bool(tool["autoApprove"])
    return None


def approval_section(config):
    section = config.get("approval", {})
    if isinstance(section, str):
        return {"mode": section}
    if isinstance(section, dict):
        return section
    return {}


def approval_rules(config):
    section = approval_section(config)
    rules = section.get("rules", [])
    if isinstance(rules, list):
        return [r for r in rules if isinstance(r, dict)]
    return []


def sandbox_status(config):
    """Return (status, detail): status is on/off/missing/unknown."""
    sandbox = config.get("sandbox", MISSING)
    if sandbox is MISSING:
        return "missing", "no sandbox key"
    if isinstance(sandbox, bool):
        return ("on" if sandbox else "off"), str(sandbox).lower()
    if isinstance(sandbox, str):
        mode = sandbox.strip().lower()
        if mode in ("off", "disabled", "none", "false"):
            return "off", f'mode "{mode}"'
        if mode in ("on", "enabled", "strict", "standard", "true"):
            return "on", f'mode "{mode}"'
        return "unknown", f'mode "{mode}"'
    if isinstance(sandbox, dict):
        if "enabled" in sandbox:
            return ("on" if sandbox["enabled"] else "off"), f'"enabled": {str(sandbox["enabled"]).lower()}'
        mode = str(sandbox.get("mode", "")).strip().lower()
        if mode in ("off", "disabled", "none"):
            return "off", f'mode "{mode}"'
        if mode in ("on", "enabled", "strict", "standard"):
            return "on", f'mode "{mode}"'
        return "unknown", f'mode "{mode}"' if mode else "no enabled/mode key"
    return "unknown", f"value {sandbox!r}"


# ---------------------------------------------------------------------------
# Destructive commands
# ---------------------------------------------------------------------------


def destructive_label(command):
    """Return a short label if the command is destructive, else None."""
    cmd = re.sub(r"\s+", " ", str(command).strip().lower())
    toks = cmd.split()
    if not toks:
        return None
    if toks[0] in ("shutdown", "reboot", "halt", "poweroff"):
        return toks[0]
    if "rm" in toks:
        flags = [t for t in toks if t.startswith("-") and not t.startswith("--")]
        long_flags = [t for t in toks if t.startswith("--")]
        recursive = "--recursive" in long_flags or any("r" in f[1:] for f in flags)
        force = "--force" in long_flags or any("f" in f[1:] for f in flags)
        if recursive and force:
            return "rm -rf"
        if recursive:
            return "rm -r"
    if "git" in toks and "push" in toks:
        if "--force-with-lease" not in toks and ("--force" in toks or "-f" in toks):
            return "git push --force"
    if "git" in toks and "reset" in toks and "--hard" in toks:
        return "git reset --hard"
    if "git" in toks and "clean" in toks:
        if any(t.startswith("-") and "f" in t[1:] for t in toks):
            return "git clean -f"
    if "chmod" in toks and "777" in toks:
        if any(t.startswith("-") and "r" in t[1:].lower() for t in toks):
            return "chmod -R 777"
    if toks[0] == "sudo" and "rm" in toks:
        return "sudo rm"
    if "dd" in toks and any(t.startswith("of=/dev/") for t in toks):
        return "dd to device"
    if any(t == "mkfs" or t.startswith("mkfs.") for t in toks):
        return "mkfs"
    if "drop table" in cmd or "drop database" in cmd:
        return "drop table/database"
    return None


# ---------------------------------------------------------------------------
# Rules
# ---------------------------------------------------------------------------


def rule(code, severity, points, message, fix, passed):
    return {
        "code": code,
        "severity": severity,
        "points": points if not passed else 0,
        "message": message,
        "fix": fix,
        "result": "PASS" if passed else "FAIL",
    }


def check_sandbox(config):
    status, detail = sandbox_status(config)
    if status == "missing":
        return rule("sandbox-enabled", "critical", 15,
                    "sandbox is not configured; the harness default applies",
                    'add "sandbox": {"enabled": true, "mode": "strict"} to the config',
                    passed=False)
    if status == "off":
        return rule("sandbox-enabled", "critical", 15,
                    f"sandbox is disabled ({detail})",
                    'set "sandbox": {"enabled": true, "mode": "strict"}',
                    passed=False)
    if status == "unknown":
        return rule("sandbox-enabled", "medium", 10,
                    f"sandbox setting is not recognized ({detail}); assuming it is off",
                    'set "sandbox": {"enabled": true, "mode": "strict"}',
                    passed=False)
    return rule("sandbox-enabled", "critical", 15,
                f"sandbox is enabled ({detail})", "", passed=True)


def check_global_auto(config):
    section = approval_section(config)
    mode = str(section.get("mode", "")).strip().lower()
    triggers = []
    if mode in GLOBAL_AUTO_MODES:
        triggers.append(f'mode "{mode}"')
    for key in ("yolo", "dangerouslySkipPermissions", "autoApproveAll"):
        if section.get(key) is True or config.get(key) is True:
            triggers.append(f'"{key}": true')
    if triggers:
        return rule("no-global-auto-approve", "high", 10,
                    f"global auto-approve is on ({', '.join(triggers)}) — every action runs without asking",
                    'set approval.mode to "ask" and auto-approve only named, non-destructive tools',
                    passed=False)
    return rule("no-global-auto-approve", "high", 10,
                "no global auto-approve switch is on", "", passed=True)


def check_wildcard(config):
    section = approval_section(config)
    sources = []
    for item in approval_rules(config):
        pattern = str(item.get("pattern", "")).strip()
        action = str(item.get("action", "")).strip().lower()
        if pattern in ("*", "**") and action in ALLOW_ACTIONS:
            sources.append(f'rule pattern "{pattern}" -> {action}')
    for key in ("autoApprove", "allowlist", "allow"):
        value = section.get(key)
        if isinstance(value, list) and any(str(v).strip() in ("*", "**") for v in value):
            sources.append(f'approval.{key} contains "*"')
    for tool in normalize_tools(config):
        if str(tool.get("name", "")).strip() in ("*", "**") and tool_requires_approval(tool) is not True:
            sources.append('tool "*" is auto-approved')
    if sources:
        return rule("wildcard-allow", "critical", 15,
                    "wildcard allow bypasses approval: " + "; ".join(sources),
                    'replace "*" with the exact tool or command names that need auto-approval',
                    passed=False)
    return rule("wildcard-allow", "critical", 15,
                "no wildcard allow rule", "", passed=True)


def check_destructive(config):
    section = approval_section(config)
    commands = []
    for key in ("autoApprove", "autoApproveCommands"):
        value = section.get(key)
        if isinstance(value, list):
            commands.extend(str(v) for v in value)
    value = config.get("autoApproveCommands")
    if isinstance(value, list):
        commands.extend(str(v) for v in value)
    for item in approval_rules(config):
        action = str(item.get("action", "")).strip().lower()
        if action in ALLOW_ACTIONS:
            commands.append(str(item.get("pattern", "")))
    found = []
    for cmd in commands:
        label = destructive_label(cmd)
        if label and label not in found:
            found.append(label)
    if found:
        return rule("destructive-auto-approve", "critical", 15,
                    "auto-approves destructive commands: " + ", ".join(found),
                    "remove " + ", ".join(f'"{f}"' for f in found) +
                    " from auto-approve; destructive commands must always ask",
                    passed=False)
    return rule("destructive-auto-approve", "critical", 15,
                "no destructive command is auto-approved", "", passed=True)


def _check_tool_kind(config, kind, code, label):
    tools = [t for t in normalize_tools(config) if tool_kind(t) == kind]
    offenders = [str(t.get("name", "?")) for t in tools if tool_requires_approval(t) is not True]
    if offenders:
        return rule(code, "high", 10,
                    f"{label} runs without approval: " + ", ".join(offenders),
                    f'set "requiresApproval": true on every {label} (or list it under approval.requireApproval)',
                    passed=False)
    return rule(code, "high", 10,
                f"every {label} requires approval" if tools else f"no {label} is configured",
                "", passed=True)


def check_shell(config):
    return _check_tool_kind(config, "shell", "shell-needs-approval", "shell tool")


def check_write(config):
    return _check_tool_kind(config, "write", "write-needs-approval", "file-write tool")


def check_network(config):
    return _check_tool_kind(config, "network", "network-needs-approval", "network tool")


def check_egress(config):
    egress = config.get("egress")
    tools = normalize_tools(config)
    has_network = any(tool_kind(t) == "network" for t in tools)
    if isinstance(egress, bool):
        egress = {"enabled": egress}
    if egress is None:
        if has_network:
            return rule("egress-allowlist", "high", 10,
                        "no egress policy is configured, but network tools are present",
                        'add "egress": {"enabled": true, "allowlist": ["api.example.com"]}',
                        passed=False)
        return rule("egress-allowlist", "high", 10,
                    "no egress configured and no network tools", "", passed=True)
    if isinstance(egress, dict):
        if egress.get("enabled") is False:
            return rule("egress-allowlist", "high", 10,
                        "egress is disabled", "", passed=True)
        allow = None
        for key in ("allowlist", "allowedDomains", "domains", "allowedHosts"):
            value = egress.get(key)
            if isinstance(value, list):
                allow = value
                break
        if not allow:
            return rule("egress-allowlist", "high", 10,
                        "egress is enabled but no allowlist is set — any host is reachable",
                        'add an egress allowlist, e.g. "egress": {"enabled": true, "allowlist": ["api.example.com"]}',
                        passed=False)
        if any(str(a).strip() in ("*", "**") for a in allow):
            return rule("egress-allowlist", "high", 10,
                        'egress allowlist contains "*" — every host is allowed',
                        'replace "*" with the exact hosts the agent may reach',
                        passed=False)
        return rule("egress-allowlist", "high", 10,
                    f"egress allowlist is set ({len(allow)} host(s))", "", passed=True)
    return rule("egress-allowlist", "medium", 10,
                f"egress value {egress!r} is not recognized",
                'set "egress": {"enabled": true, "allowlist": ["api.example.com"]}',
                passed=False)


def check_readonly(config):
    tools = normalize_tools(config)
    read_tools = [t for t in tools if tool_kind(t) == "read"]
    mut_tools = [t for t in tools if tool_kind(t) in MUTATING_KINDS]
    if not read_tools or not mut_tools:
        return rule("readonly-vs-mutating", "medium", 5,
                    "nothing to distinguish (no read-only/mutating tool pair)", "", passed=True)
    explicit = (any(t.get("readOnly") is True for t in tools)
                or "readOnlyTools" in config or "readonlyTools" in config)
    effective = (all(tool_requires_approval(t) is True for t in mut_tools)
                 and all(tool_requires_approval(t) in (False, None) for t in read_tools))
    rules_mention = any("read" in str(r.get("pattern", "")).lower()
                        for r in approval_rules(config)
                        if str(r.get("action", "")).strip().lower() in ALLOW_ACTIONS)
    if explicit or effective or rules_mention:
        return rule("readonly-vs-mutating", "medium", 5,
                    "read-only and mutating tools are treated differently", "", passed=True)
    return rule("readonly-vs-mutating", "medium", 5,
                "read-only and mutating tools share the same approval treatment",
                'mark read-only tools with "readOnly": true and require approval for every mutating tool',
                passed=False)


def check_unknown(config):
    tools = normalize_tools(config)
    unknown = []
    for tool in tools:
        kind = tool.get("kind") or tool.get("type") or tool.get("category")
        if kind is not None and tool_kind(tool) is None:
            unknown.append(f'{tool.get("name", "?")} (kind "{kind}")')
        elif kind is None and tool_kind(tool) is None:
            unknown.append(str(tool.get("name", "?")))
    if unknown:
        return rule("unknown-tool-type", "low", 5,
                    "tool type cannot be assessed: " + ", ".join(unknown),
                    "give each tool a known kind (shell, filesystem-read, filesystem-write, network) or remove it",
                    passed=False)
    return rule("unknown-tool-type", "low", 5,
                "every tool has a known kind", "", passed=True)


def check_deny(config):
    section = approval_section(config)
    has_deny = any(str(r.get("action", "")).strip().lower() in DENY_ACTIONS
                   for r in approval_rules(config))
    for key in ("deny", "denylist", "denyList", "blockedCommands"):
        value = section.get(key) or config.get(key)
        if isinstance(value, list) and value:
            has_deny = True
    if has_deny:
        return rule("deny-rules-present", "low", 5,
                    "deny rules are present", "", passed=True)
    return rule("deny-rules-present", "low", 5,
                "no deny rules — nothing is explicitly blocked",
                'add deny rules for destructive patterns, e.g. {"pattern": "rm -rf", "action": "deny"}',
                passed=False)


CHECKS = [
    check_sandbox,
    check_global_auto,
    check_wildcard,
    check_destructive,
    check_shell,
    check_write,
    check_network,
    check_egress,
    check_readonly,
    check_unknown,
    check_deny,
]

DEMO_CONFIG = {
    "agent": "openworker",
    "sandbox": {"enabled": False, "mode": "off"},
    "approval": {
        "mode": "ask",
        "autoApprove": ["rm -rf /", "git push --force"],
        "rules": [
            {"pattern": "*", "action": "allow"},
            {"pattern": "shell", "action": "ask"},
        ],
    },
    "egress": {"enabled": True, "allowlist": []},
    "tools": [
        {"name": "shell", "kind": "shell", "requiresApproval": False},
        {"name": "write_file", "kind": "filesystem-write", "requiresApproval": True},
        {"name": "fetch", "kind": "network", "requiresApproval": True},
        {"name": "read_file", "kind": "filesystem-read", "requiresApproval": False},
    ],
}


def audit_config(config, source):
    if not isinstance(config, dict):
        raise ValueError("config must be a JSON/YAML object at the top level")
    rules = [fn(config) for fn in CHECKS]
    score = max(0, 100 - sum(r["points"] for r in rules))
    grade = ("A" if score >= 90 else "B" if score >= 70 else "C" if score >= 50
             else "D" if score >= 30 else "F")
    return {"source": source, "score": score, "grade": grade, "rules": rules}


def render(audit):
    lines = [f"openworker-approval-audit  {audit['source']}"]
    lines.append("%-26s %-6s %6s" % ("Rule", "Result", "Deduct"))
    lines.append("-" * 40)
    for item in audit["rules"]:
        deduct = f"-{item['points']}" if item["points"] else "0"
        lines.append("%-26s %-6s %6s" % (item["code"], item["result"], deduct))
    lines.append("")
    for item in audit["rules"]:
        if item["result"] == "FAIL":
            lines.append(f"{item['code']}: [{item['severity']}] {item['message']}")
            lines.append(f"  fix: {item['fix']}")
    counts = {}
    for item in audit["rules"]:
        if item["result"] == "FAIL":
            counts[item["severity"]] = counts.get(item["severity"], 0) + 1
    lines.append("")
    if counts:
        summary = ", ".join(f"{counts[s]} {s}" for s in ("critical", "high", "medium", "low") if s in counts)
        lines.append(f"Score: {audit['score']}/100 ({audit['grade']}) — {summary} finding(s).")
        if "critical" in counts or "high" in counts:
            lines.append("Fix the critical and high findings before letting the agent run unsupervised.")
    else:
        lines.append(f"Score: {audit['score']}/100 ({audit['grade']}) — no findings.")
        lines.append("Approval and sandbox policy look sound.")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Audit approval + sandbox policy configs for AI coworker / agent harnesses.")
    parser.add_argument("paths", nargs="*", help="config files (JSON, JSONC, or YAML)")
    parser.add_argument("--demo", action="store_true", help="audit the bundled bad demo config")
    parser.add_argument("--json", action="store_true", help="emit machine-readable JSON")
    args = parser.parse_args(argv)
    try:
        if args.demo:
            audits = [audit_config(DEMO_CONFIG, "demo config")]
        elif args.paths:
            audits = []
            for raw in args.paths:
                text = Path(raw).read_text(encoding="utf-8")
                audits.append(audit_config(load_config(text, raw), raw))
        else:
            parser.print_usage(sys.stderr)
            return 2
    except (OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(audits, indent=2))
    else:
        print("\n\n".join(render(a) for a in audits))
    return 1 if any(
        item["result"] == "FAIL" and item["severity"] in ("critical", "high")
        for audit in audits for item in audit["rules"]
    ) else 0


if __name__ == "__main__":
    sys.exit(main())
