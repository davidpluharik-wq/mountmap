"""Mount-table merge and boot-hazard audit."""

from __future__ import annotations

from typing import Dict

from .fstab import load_fstab
from .model import (
    Finding,
    MountDefinition,
    MountEntry,
    MountmapError,
    ScanResult,
    normalize_target,
)
from .root import RootLoopError, SafeRoot
from .units import build_unit_mounts, load_units

NETWORK_FSTYPES = {
    "nfs",
    "nfs4",
    "cifs",
    "smbfs",
    "sshfs",
    "curlftpfs",
    "davfs2",
    "glusterfs",
    "ceph",
    "rbd",
}
VIRTUAL_FSTYPES = {
    "proc",
    "sysfs",
    "tmpfs",
    "devtmpfs",
    "devpts",
    "debugfs",
    "securityfs",
    "cgroup",
    "cgroup2",
    "pstore",
    "bpf",
    "mqueue",
    "hugetlbfs",
    "configfs",
    "efivarfs",
    "tracefs",
    "autofs",
    "fusectl",
    "binfmt_misc",
}
ESSENTIAL_TARGETS = {"/", "/usr", "/var", "/boot", "/boot/efi", "/efi", "/run"}


def is_network(fstype: str, source: str) -> bool:
    lowered = fstype.lower()
    if lowered in NETWORK_FSTYPES or lowered.startswith("fuse.sshfs"):
        return True
    if ":" in source and not source.startswith("/dev/"):
        return True
    return False


def is_virtual(fstype: str) -> bool:
    return fstype.lower() in VIRTUAL_FSTYPES


def load(root_arg: str) -> ScanResult:
    root = SafeRoot(root_arg)
    result = ScanResult(root=root_arg)
    try:
        fstab_definitions, fstab_findings = load_fstab(root)
        units, unit_load_findings = load_units(root)
    except RootLoopError as exc:
        raise MountmapError(str(exc)) from exc
    unit_definitions, automounts, unit_findings = build_unit_mounts(units)
    result.automounts_total = len(automounts)
    for finding in fstab_findings + unit_load_findings + unit_findings:
        result.add(finding)

    entries: Dict[str, MountEntry] = {}

    def entry_for(target: str) -> MountEntry:
        entry = entries.get(target)
        if entry is None:
            entry = MountEntry(target=target)
            entries[target] = entry
        return entry

    for definition in fstab_definitions + unit_definitions:
        entry_for(definition.target).definitions.append(definition)
    for target, origin in automounts.items():
        if target in entries:
            entries[target].automount_origin = origin
    result.entries = entries

    for target in sorted(entries):
        entry = entries[target]
        all_swap = all(definition.fstype.lower() == "swap" for definition in entry.definitions)
        if len(entry.definitions) > 1 and not all_swap:
            origins = ", ".join(definition.origin_text() for definition in entry.definitions)
            result.add(
                Finding(
                    code="duplicate-target",
                    severity="error",
                    message="target {} is defined {} times: {}".format(
                        target, len(entry.definitions), origins
                    ),
                    target=target,
                    origin=entry.definitions[0].origin,
                    line=entry.definitions[0].line,
                )
            )
        missing_reported = False
        for definition in entry.definitions:
            for finding, is_mountpoint in audit_definition(root, entry, definition):
                if is_mountpoint:
                    if missing_reported:
                        continue
                    missing_reported = True
                result.add(finding)

    for target in sorted(automounts):
        entry = entries.get(target)
        if entry is None or not entry.definitions:
            result.add(
                Finding(
                    code="dangling-automount",
                    severity="warning",
                    message="automount has no matching .mount unit or fstab entry",
                    target=target,
                    origin=automounts[target],
                )
            )
    return result


def audit_definition(root: SafeRoot, entry: MountEntry, definition: MountDefinition):
    target = definition.target
    fstype = definition.fstype.lower()
    is_swap = fstype == "swap"
    network = is_network(fstype, definition.source)
    virtual = is_virtual(fstype)
    automount = entry.automount_enabled()
    noauto = definition.has_option("noauto")
    boot_blocking = not automount and not noauto

    if network and not definition.has_option("_netdev") and boot_blocking:
        yield (
            Finding(
                code="network-mount-blocking",
                severity="warning",
                message="network mount may block boot; add _netdev,nofail",
                target=target,
                origin=definition.origin,
                line=definition.line,
            ),
            False,
        )

    if (
        boot_blocking
        and not is_swap
        and not virtual
        and target not in ESSENTIAL_TARGETS
        and not definition.has_option("nofail")
    ):
        yield (
            Finding(
                code="nofail-missing",
                severity="warning",
                message="mount failure may drop boot to emergency mode; add nofail",
                target=target,
                origin=definition.origin,
                line=definition.line,
            ),
            False,
        )

    if not is_swap and not virtual and target != "/":
        try:
            exists = root.is_dir(target)
        except RootLoopError:
            yield (
                Finding(
                    code="mountpoint-loop",
                    severity="error",
                    message="symlink loop while resolving mountpoint",
                    target=target,
                    origin=definition.origin,
                    line=definition.line,
                ),
                True,
            )
        else:
            if not exists:
                severity = "warning" if network else "error"
                yield (
                    Finding(
                        code="mountpoint-missing",
                        severity=severity,
                        message="mountpoint {} does not exist under the staged root".format(target),
                        target=target,
                        origin=definition.origin,
                        line=definition.line,
                    ),
                    True,
                )

    if definition.kind == "fstab" and not is_swap and target == "/":
        if definition.passno != 1:
            yield (
                Finding(
                    code="root-passno",
                    severity="warning",
                    message="root filesystem passno is {}; expected 1 so fsck runs at boot".format(
                        definition.passno
                    ),
                    target=target,
                    origin=definition.origin,
                    line=definition.line,
                ),
                False,
            )


def explain(root_arg: str, target_arg: str) -> ScanResult:
    result = load(root_arg)
    target = normalize_target(target_arg)
    entry = result.entries.get(target)
    if entry is None or not entry.definitions:
        raise MountmapError("no mount is defined for {}".format(target))
    result.target = target
    result.findings = [finding for finding in result.findings if finding.target == target]
    return result


def list_mounts(root_arg: str) -> ScanResult:
    return load(root_arg)
