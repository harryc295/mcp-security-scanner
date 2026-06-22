#!/usr/bin/env python3
"""MCP security scanner: audits MCP server configs and tool definitions for
known risk patterns (tool poisoning, lethal trifecta, shadowing, rug-pull
supply chain, plaintext secrets)."""
import argparse
import json
import pathlib
import sys
from datetime import datetime, timezone

from rules import (
    RULES,
    SEVERITY_RANK,
    Finding,
    check_lethal_trifecta,
    check_plaintext_secrets,
    check_tool_shadowing,
    check_unpinned_supply_chain,
)


def scan(config: dict, tools_by_server: dict) -> list:
    findings = []

    for server, tools in tools_by_server.items():
        for tool in tools:
            for rule in RULES:
                detail = rule.check(tool)
                if detail:
                    findings.append(Finding(rule.id, rule.severity, server, tool.get("name"), f"{rule.summary} -- {detail}"))
        findings += check_lethal_trifecta(server, tools)

    findings += check_tool_shadowing(tools_by_server)

    for server, server_config in config.get("mcpServers", {}).items():
        findings += check_unpinned_supply_chain(server, server_config)
        findings += check_plaintext_secrets(server, server_config)

    return findings


def highest_severity(findings):
    if not findings:
        return None
    return max((f.severity for f in findings), key=lambda s: SEVERITY_RANK[s])


def to_markdown(findings) -> str:
    lines = [
        "# MCP Security Scan Report",
        "",
        f"- Generated: {datetime.now(timezone.utc).isoformat()}",
        f"- Findings: {len(findings)}",
        "",
    ]
    if not findings:
        lines.append("No findings.")
        return "\n".join(lines)

    counts = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    lines.append("| Severity | Count |")
    lines.append("|---|---|")
    for sev in ("critical", "high", "medium", "low"):
        if sev in counts:
            lines.append(f"| {sev} | {counts[sev]} |")
    lines.append("")
    lines.append("| Severity | Server | Tool | Rule | Message |")
    lines.append("|---|---|---|---|---|")
    for f in sorted(findings, key=lambda f: -SEVERITY_RANK[f.severity]):
        lines.append(f"| {f.severity} | {f.server} | {f.tool or '-'} | {f.rule_id} | {f.message} |")
    return "\n".join(lines)


def to_json(findings) -> str:
    return json.dumps([f.__dict__ for f in findings], indent=2)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", type=pathlib.Path, help="MCP server config JSON (Claude Desktop/Code 'mcpServers' format)")
    parser.add_argument("--tools", type=pathlib.Path, help="Tool capture JSON: {server_name: [tool, ...]} from tools/list")
    parser.add_argument("--out", type=pathlib.Path, default=pathlib.Path("mcp-scan-report.md"))
    parser.add_argument("--format", choices=("markdown", "json"), default="markdown")
    parser.add_argument("--fail-on", choices=("low", "medium", "high", "critical"), default="critical",
                         help="Exit 1 if any finding at or above this severity is found (for CI gating)")
    args = parser.parse_args()

    if not args.config and not args.tools:
        parser.error("pass --config and/or --tools -- nothing to scan otherwise")

    config = json.loads(args.config.read_text()) if args.config else {}
    tools_by_server = json.loads(args.tools.read_text()) if args.tools else {}

    findings = scan(config, tools_by_server)
    report = to_markdown(findings) if args.format == "markdown" else to_json(findings)
    args.out.write_text(report, encoding="utf-8")

    print(f"{len(findings)} finding(s) -- report written to {args.out}")
    worst = highest_severity(findings)
    if worst and SEVERITY_RANK[worst] >= SEVERITY_RANK[args.fail_on]:
        print(f"FAIL: highest severity found is '{worst}' (fail-on={args.fail_on})", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
