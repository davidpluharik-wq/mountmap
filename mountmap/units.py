"""Reader for systemd ``.mount`` and ``.automount`` units inside a staged root."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .fstab import split_options
from .model import Finding, MountDefinition, normalize_target
from .root import RootLoopError, SafeRoot

# Lowest precedence first; later directories shadow earlier ones.
UNIT_DIRS: Tuple[str, ...] = (
    "/usr/lib/systemd/system",
    "/usr/local/lib/systemd/system",
    "/run/systemd/system",
    "/etc/systemd/system",
)
HEX_ESCAPE_RE = re.compile(r"\\x([0-9A-Fa-f]{2})")


@dataclass
class UnitFile:
    name: str
    kind: str  # "mount" or "automount"
    path: str
    values: Dict[str, str] = field(default_factory=dict)
    malformed: List[Tuple[int, str]] = field(default_factory=list)


def unescape_unit_name(name: str) -> str:
    stem = name.rsplit(".", 1)[0]
    replaced = stem.replace("-", "/")
    decoded = HEX_ESCAPE_RE.sub(lambda match: chr(int(match.group(1), 16)), replaced)
    return normalize_target("/" + decoded.lstrip("/"))


def parse_unit(name: str, kind: str, path: str, text: str) -> UnitFile:
    unit = UnitFile(name=name, kind=kind, path=path)
    section = ""
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            section = line[1:-1].strip().lower()
            continue
        if "=" not in line:
            unit.malformed.append((number, "expected Key=Value"))
            continue
        key, value = line.split("=", 1)
        key = key.strip().lower()
        value = value.strip()
        if not key:
            unit.malformed.append((number, "empty key"))
            continue
        unit.values["{}.{}".format(section, key)] = value
    return unit


def load_units(root: SafeRoot) -> Tuple[List[UnitFile], List[Finding]]:
    """Return visible unit files after directory shadowing and masks."""
    findings: List[Finding] = []
    records: Dict[str, Optional[UnitFile]] = {}
    for directory in UNIT_DIRS:
        try:
            names = root.list_dir(directory)
        except RootLoopError:
            names = []
        for name in names:
            if name.endswith(".mount"):
                kind = "mount"
            elif name.endswith(".automount"):
                kind = "automount"
            else:
                continue
            virtual = directory + "/" + name
            try:
                resolved = root.resolve(virtual)
            except RootLoopError:
                findings.append(
                    Finding(
                        code="unit-loop",
                        severity="warning",
                        message="symlink loop while resolving unit; treated as masked",
                        target="",
                        origin=virtual,
                    )
                )
                records[name] = None
                continue
            if resolved == "/dev/null":
                records[name] = None
                continue
            host_text = root.read_text(resolved)
            if host_text is None:
                # Missing, a device node, a directory, too large or unreadable: systemd
                # treats an empty or /dev/null unit as masked.
                records[name] = None
                continue
            if host_text == "":
                records[name] = None
                continue
            records[name] = parse_unit(name, kind, virtual, host_text)
    units = [records[name] for name in sorted(records) if records[name] is not None]
    return units, findings


def build_unit_mounts(
    units: List[UnitFile],
) -> Tuple[List[MountDefinition], Dict[str, str], List[Finding]]:
    """Turn visible units into mount definitions and automount targets."""
    definitions: List[MountDefinition] = []
    automounts: Dict[str, str] = {}
    findings: List[Finding] = []
    for unit in units:
        for line, message in unit.malformed:
            findings.append(
                Finding(
                    code="unit-malformed",
                    severity="warning",
                    message="{}; line ignored".format(message),
                    origin=unit.path,
                    line=line,
                )
            )
        if unit.kind == "automount":
            where = unit.values.get("automount.where", "").strip()
            if where and not where.startswith("/"):
                target = normalize_target(where)
                findings.append(
                    Finding(
                        code="unit-invalid-where",
                        severity="error",
                        message="Where={!r} is not absolute".format(where),
                        target=target,
                        origin=unit.path,
                    )
                )
            else:
                target = normalize_target(where) if where else unescape_unit_name(unit.name)
            automounts[target] = unit.path
            continue

        where = unit.values.get("mount.where", "").strip()
        if where and not where.startswith("/"):
            target = normalize_target(where)
            findings.append(
                Finding(
                    code="unit-invalid-where",
                    severity="error",
                    message="Where={!r} is not absolute".format(where),
                    target=target,
                    origin=unit.path,
                )
            )
        else:
            target = normalize_target(where) if where else unescape_unit_name(unit.name)
        source = unit.values.get("mount.what", "").strip()
        fstype = unit.values.get("mount.type", "").strip().lower()
        options_text = unit.values.get("mount.options", "").strip()
        if not source:
            findings.append(
                Finding(
                    code="unit-missing-source",
                    severity="error",
                    message="[Mount] What= is missing",
                    target=target,
                    origin=unit.path,
                )
            )
        if not fstype:
            findings.append(
                Finding(
                    code="unit-missing-type",
                    severity="warning",
                    message="[Mount] Type= is missing; assuming auto",
                    target=target,
                    origin=unit.path,
                )
            )
            fstype = "auto"
        definitions.append(
            MountDefinition(
                target=target,
                source=source,
                fstype=fstype,
                options=split_options(options_text) if options_text else ["defaults"],
                origin=unit.path,
                kind="mount",
            )
        )
    return definitions, automounts, findings
