"""Text rendering for mountmap reports."""

from __future__ import annotations

from typing import List

from .model import Finding, ScanResult

COLORS = {
    "error": "\x1b[31m",
    "warning": "\x1b[33m",
    "reset": "\x1b[0m",
    "bold": "\x1b[1m",
}


def _paint(text: str, color: str, enabled: bool) -> str:
    if not enabled:
        return text
    return "{}{}{}".format(COLORS.get(color, ""), text, COLORS["reset"])


def _finding_lines(findings: List[Finding], color: bool) -> List[str]:
    lines: List[str] = []
    for finding in findings:
        label = _paint(finding.severity.upper().ljust(7), finding.severity, color)
        lines.append(
            "  {} {}  {}  [{}]".format(
                label, finding.location().ljust(20), finding.message, finding.code
            )
        )
    return lines


def render_audit(result: ScanResult, color: bool = False) -> str:
    lines = [
        "{}  {}".format(_paint("mount audit", "bold", color), result.root),
        "score: {}/100  errors: {}  warnings: {}".format(
            result.score(), result.errors, result.warnings
        ),
    ]
    findings = result.sorted_findings()
    if not findings:
        lines.append("no findings")
    for severity in ("error", "warning"):
        group = [finding for finding in findings if finding.severity == severity]
        if not group:
            continue
        lines.append("")
        lines.append(
            "{} {}: {}".format(severity, "findings" if len(group) != 1 else "finding", len(group))
        )
        lines.extend(_finding_lines(group, color))
    lines.append("")
    lines.append(
        "{} errors, {} warnings; {} mounts, {} definitions, {} automount units".format(
            result.errors,
            result.warnings,
            len(result.entries),
            result.definition_count,
            result.automounts_total,
        )
    )
    return "\n".join(lines) + "\n"


def render_list(result: ScanResult) -> str:
    rows = [("TARGET", "SOURCE", "FSTYPE", "OPTIONS", "ORIGIN", "PASSNO")]
    for entry in result.sorted_entries():
        for definition in entry.definitions:
            rows.append(
                (
                    definition.target,
                    definition.source or "-",
                    definition.fstype or "-",
                    definition.option_text() or "-",
                    definition.origin_text(),
                    str(definition.passno) if definition.kind == "fstab" else "-",
                )
            )
    widths = [max(len(row[index]) for row in rows) for index in range(5)]
    lines = ["{}  {}".format("mount list", result.root)]
    for row in rows:
        parts = [row[index].ljust(widths[index]) for index in range(5)]
        parts.append(row[5])
        lines.append("  ".join(parts).rstrip())
    return "\n".join(lines) + "\n"


def render_explain(result: ScanResult, color: bool = False) -> str:
    entry = result.entries[result.target]
    lines = [
        "{}  {}".format(_paint("mount explain", "bold", color), result.target),
        "definitions: {}".format(len(entry.definitions)),
    ]
    for index, definition in enumerate(entry.definitions, start=1):
        detail = "{}  {}  {}  {}".format(
            definition.source or "-",
            definition.fstype or "-",
            definition.option_text() or "-",
            definition.origin_text(),
        )
        if definition.kind == "fstab":
            detail += "  passno={}".format(definition.passno)
        lines.append("  {}. {}".format(index, detail))
    if entry.automount_origin:
        lines.append("automount: yes  {}".format(entry.automount_origin))
    elif entry.automount_enabled():
        lines.append("automount: yes  x-systemd.automount")
    else:
        lines.append("automount: no")
    findings = result.sorted_findings()
    lines.append("")
    if not findings:
        lines.append("findings: none")
    else:
        lines.append(
            "findings: {} ({} error, {} warning)".format(
                len(findings), result.errors, result.warnings
            )
        )
        lines.extend(_finding_lines(findings, color))
    return "\n".join(lines) + "\n"
