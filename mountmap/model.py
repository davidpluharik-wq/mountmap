"""Shared data types for mountmap."""

from __future__ import annotations

import posixpath
from dataclasses import dataclass, field
from typing import Dict, List, Optional


class MountmapError(Exception):
    """Raised for an invalid root, unreadable root or lookup failure."""


def normalize_target(raw: str) -> str:
    """Return a normalized absolute mountpoint or unit target path."""
    text = raw.strip()
    if not text.startswith("/"):
        text = "/" + text
    normalized = posixpath.normpath(text)
    while normalized.startswith("//"):
        normalized = normalized[1:]
    return normalized or "/"


@dataclass(frozen=True)
class Finding:
    code: str
    severity: str  # "error" or "warning"
    message: str
    target: str = ""
    origin: str = ""
    line: int = 0

    def location(self) -> str:
        if self.target:
            return self.target
        if self.origin and self.line:
            return "{}:{}".format(self.origin, self.line)
        if self.origin:
            return self.origin
        return "-"

    def sort_key(self):
        return (self.severity != "error", self.location(), self.code, self.message)

    def as_dict(self) -> dict:
        payload = {
            "code": self.code,
            "severity": self.severity,
            "message": self.message,
        }
        if self.target:
            payload["target"] = self.target
        if self.origin:
            payload["origin"] = self.origin
        if self.line:
            payload["line"] = self.line
        return payload


@dataclass
class MountDefinition:
    target: str
    source: str
    fstype: str
    options: List[str]
    passno: int = 0
    freq: int = 0
    origin: str = ""
    line: int = 0
    kind: str = "fstab"  # "fstab" or "mount"

    def option_text(self) -> str:
        return ",".join(self.options)

    def origin_text(self) -> str:
        if self.line:
            return "{}:{}".format(self.origin, self.line)
        return self.origin

    def has_option(self, name: str) -> bool:
        for option in self.options:
            base = option.split("=", 1)[0]
            if base == name:
                return True
        return False

    def as_dict(self) -> dict:
        payload = {
            "target": self.target,
            "source": self.source,
            "fstype": self.fstype,
            "options": list(self.options),
            "origin": self.origin,
            "kind": self.kind,
        }
        if self.line:
            payload["line"] = self.line
        if self.kind == "fstab":
            payload["passno"] = self.passno
            payload["freq"] = self.freq
        return payload


@dataclass
class MountEntry:
    target: str
    definitions: List[MountDefinition] = field(default_factory=list)
    automount_origin: Optional[str] = None

    @property
    def primary(self) -> MountDefinition:
        return self.definitions[0]

    def automount_enabled(self) -> bool:
        if self.automount_origin:
            return True
        return any(definition.has_option("x-systemd.automount") for definition in self.definitions)

    def as_dict(self) -> dict:
        payload = {
            "target": self.target,
            "automount": self.automount_enabled(),
            "definitions": [definition.as_dict() for definition in self.definitions],
        }
        if self.automount_origin:
            payload["automount_origin"] = self.automount_origin
        return payload


@dataclass
class ScanResult:
    root: str
    findings: List[Finding] = field(default_factory=list)
    entries: Dict[str, MountEntry] = field(default_factory=dict)
    unit_findings: List[Finding] = field(default_factory=list)
    automounts_total: int = 0
    target: str = ""

    def add(self, finding: Finding) -> None:
        self.findings.append(finding)

    @property
    def errors(self) -> int:
        return sum(1 for finding in self.findings if finding.severity == "error")

    @property
    def warnings(self) -> int:
        return sum(1 for finding in self.findings if finding.severity == "warning")

    @property
    def definition_count(self) -> int:
        return sum(len(entry.definitions) for entry in self.entries.values())

    def sorted_findings(self) -> List[Finding]:
        return sorted(self.findings, key=lambda finding: finding.sort_key())

    def sorted_entries(self) -> List[MountEntry]:
        return [self.entries[target] for target in sorted(self.entries)]

    def score(self) -> int:
        return max(0, 100 - 12 * self.errors - 3 * self.warnings)

    def summary(self) -> dict:
        return {
            "errors": self.errors,
            "warnings": self.warnings,
            "findings": len(self.findings),
            "mounts": len(self.entries),
            "definitions": self.definition_count,
            "automount_units": self.automounts_total,
        }

    def as_dict(
        self,
        command: str,
        version: str,
        include_mounts: bool = True,
        include_findings: bool = True,
    ) -> dict:
        payload = {
            "command": command,
            "version": version,
            "root": self.root,
            "score": self.score(),
            "summary": self.summary(),
        }
        if include_findings or command != "list":
            payload["findings"] = [finding.as_dict() for finding in self.sorted_findings()]
        if self.target:
            payload["target"] = self.target
            entry = self.entries.get(self.target)
            payload["mount"] = entry.as_dict() if entry else None
        if include_mounts and command != "explain":
            payload["mounts"] = [entry.as_dict() for entry in self.sorted_entries()]
        return payload
