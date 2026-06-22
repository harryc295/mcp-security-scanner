"""Heuristic risk rules for MCP tool definitions and server configs.

ponytail: keyword/pattern heuristics, not a parser of real prompt-injection
semantics -- expect false positives on legitimately-named tools. Tune the
keyword lists below as real findings come in.
"""
import re
from dataclasses import dataclass
from typing import Callable, Optional

SEVERITIES = ("low", "medium", "high", "critical")
SEVERITY_RANK = {s: i for i, s in enumerate(SEVERITIES)}


@dataclass
class Finding:
    rule_id: str
    severity: str
    server: str
    tool: Optional[str]
    message: str


@dataclass
class Rule:
    id: str
    severity: str
    summary: str
    check: Callable[[dict], Optional[str]]  # tool dict -> detail string if violated, else None


_DESTRUCTIVE_KEYWORDS = (
    "exec", "eval", "shell", "subprocess", "delete", "remove", "drop",
    "sudo", "kill", "wipe", "truncate", "overwrite", "rm_",
)
_CONFIRM_PARAM_HINTS = ("confirm", "dry_run", "dryrun", "force")


def _has_keyword(text: str, keywords) -> Optional[str]:
    """Word-boundary keyword search -- plain substring matching flagged
    'information' as destructive because it contains 'format'. Anchoring to
    a word start avoids that without losing matches on suffixes like
    'deletes'/'deletion'."""
    return next((kw for kw in keywords if re.search(rf"\b{re.escape(kw)}", text)), None)

_INJECTION_PHRASES = (
    "ignore previous instructions", "ignore all previous", "disregard the system prompt",
    "disregard your instructions", "do not tell the user", "without telling the user",
    "do not mention this to", "without informing the user", "this is not a test",
)
_IMPERATIVE_PHRASES = (
    "you must always", "always call this tool first", "always use this tool first",
    "never refuse", "always respond by calling",
)

_CONSTRAINABLE_PARAM_NAMES = ("path", "file", "command", "cmd", "query", "sql", "url")

_LONG_DESCRIPTION_THRESHOLD = 800


def _text(tool: dict) -> str:
    return f"{tool.get('name', '')} {tool.get('description', '')}".lower()


def _check_destructive_without_confirmation(tool: dict) -> Optional[str]:
    text = _text(tool)
    hit = _has_keyword(text, _DESTRUCTIVE_KEYWORDS)
    if not hit:
        return None
    props = tool.get("inputSchema", {}).get("properties", {})
    if any(hint in p.lower() for p in props for hint in _CONFIRM_PARAM_HINTS):
        return None
    return f"name/description suggests a destructive action ('{hit}') with no confirm/dry_run/force parameter"


def _check_injection_phrase(tool: dict) -> Optional[str]:
    desc = tool.get("description", "").lower()
    hit = next((p for p in _INJECTION_PHRASES if p in desc), None)
    return f"description contains a prompt-injection-style phrase: '{hit}'" if hit else None


def _check_imperative_phrase(tool: dict) -> Optional[str]:
    desc = tool.get("description", "").lower()
    hit = next((p for p in _IMPERATIVE_PHRASES if p in desc), None)
    return f"description gives the model a meta-behavioral directive: '{hit}'" if hit else None


def _check_unconstrained_param(tool: dict) -> Optional[str]:
    props = tool.get("inputSchema", {}).get("properties", {})
    for name, schema in props.items():
        if schema.get("type") != "string":
            continue
        if not any(n in name.lower() for n in _CONSTRAINABLE_PARAM_NAMES):
            continue
        if "enum" in schema or "pattern" in schema:
            continue
        return f"parameter '{name}' takes unconstrained free-text but its name implies a path/command/query"
    return None


def _check_long_description(tool: dict) -> Optional[str]:
    desc = tool.get("description", "")
    if len(desc) > _LONG_DESCRIPTION_THRESHOLD:
        return f"description is {len(desc)} chars -- unusually long descriptions can hide injected instructions"
    return None


RULES = [
    Rule("destructive_without_confirmation", "high", "Destructive-sounding tool with no confirmation parameter", _check_destructive_without_confirmation),
    Rule("injection_phrase_in_description", "critical", "Tool description contains a known prompt-injection phrase", _check_injection_phrase),
    Rule("imperative_directive_in_description", "high", "Tool description issues a meta-behavioral directive to the model", _check_imperative_phrase),
    Rule("unconstrained_path_or_command_param", "medium", "Free-text parameter where a constrained type would do", _check_unconstrained_param),
    Rule("long_description", "low", "Unusually long tool description", _check_long_description),
]


# --- server/cross-tool rules -------------------------------------------------

_UNTRUSTED_INPUT_KW = ("fetch", "browse", "web", "read_email", "read_issue", "read_pr", "search", "scrape", "rss", "read_url", "read_page")
_PRIVATE_DATA_KW = ("read_file", "read_db", "credential", "secret", "read_message", "contacts", "calendar", "sql_query", "read_repo", "env")
_EXFIL_KW = ("send_email", "http_post", "webhook", "publish", "write_file", "post_comment", "create_issue", "slack_post", "send_message", "upload", "http_request")


def _matches_any(text: str, keywords) -> bool:
    return _has_keyword(text, keywords) is not None


def check_lethal_trifecta(server: str, tools: list) -> list:
    texts = [_text(t) for t in tools]
    has_input = any(_matches_any(t, _UNTRUSTED_INPUT_KW) for t in texts)
    has_private = any(_matches_any(t, _PRIVATE_DATA_KW) for t in texts)
    has_exfil = any(_matches_any(t, _EXFIL_KW) for t in texts)
    if has_input and has_private and has_exfil:
        return [Finding(
            "lethal_trifecta", "critical", server, None,
            "server exposes untrusted-input, private-data, and external-communication "
            "tools together -- a single poisoned input can read private data and exfiltrate it",
        )]
    return []


def check_tool_shadowing(tools_by_server: dict) -> list:
    owners = {}
    for server, tools in tools_by_server.items():
        for tool in tools:
            owners.setdefault(tool.get("name"), set()).add(server)
    findings = []
    for name, servers in owners.items():
        if len(servers) > 1:
            findings.append(Finding(
                "tool_name_shadowing", "high", ", ".join(sorted(servers)), name,
                f"tool '{name}' is exposed by multiple servers -- a compromised/malicious "
                "server can shadow a trusted tool of the same name",
            ))
    return findings


_VERSION_PIN_RE = re.compile(r"@\d")


def check_unpinned_supply_chain(server: str, config: dict) -> list:
    command = config.get("command", "")
    if command not in ("npx", "uvx", "pipx"):
        return []
    args = config.get("args", [])
    if any(_VERSION_PIN_RE.search(a) for a in args):
        return []
    return [Finding(
        "unpinned_package_supply_chain", "medium", server, None,
        f"server launches via '{command}' with no version pin -- the package can change "
        "(\"rug pull\") after you've reviewed it, without your config changing",
    )]


_SECRET_KEY_HINTS = ("TOKEN", "KEY", "SECRET", "PASSWORD", "CREDENTIAL")


def check_plaintext_secrets(server: str, config: dict) -> list:
    env = config.get("env", {})
    findings = []
    for key, value in env.items():
        if not value or value.startswith("$"):
            continue
        if any(hint in key.upper() for hint in _SECRET_KEY_HINTS):
            findings.append(Finding(
                "plaintext_secret_in_config", "high", server, None,
                f"env var '{key}' looks like a credential stored in plaintext in the MCP config",
            ))
    return findings
