"""Reader for ``/etc/fstab`` inside a staged root."""

from __future__ import annotations

import re
from typing import List, Tuple

from .model import Finding, MountDefinition, normalize_target
from .root import SafeRoot

FSTAB_PATH = "/etc/fstab"
FSTAB_ORIGIN = "/etc/fstab"
ESCAPE_RE = re.compile(r"\\([0-7]{3})")


def unescape_field(value: str) -> str:
    """Decode the octal escapes used for whitespace and backslashes in fstab."""
    return ESCAPE_RE.sub(lambda match: chr(int(match.group(1), 8)), value)


def split_options(text: str) -> List[str]:
    return [part.strip() for part in text.split(",") if part.strip()]


def parse_fstab(
    text: str, origin: str = FSTAB_ORIGIN
) -> Tuple[List[MountDefinition], List[Finding]]:
    definitions: List[MountDefinition] = []
    findings: List[Finding] = []
    for number, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        fields = line.split()
        if len(fields) < 4:
            findings.append(
                Finding(
                    code="fstab-malformed",
                    severity="warning",
                    message="expected at least 4 fields, found {}".format(len(fields)),
                    origin=origin,
                    line=number,
                )
            )
            continue
        if len(fields) > 6:
            findings.append(
                Finding(
                    code="fstab-malformed",
                    severity="warning",
                    message="expected at most 6 fields, found {}".format(len(fields)),
                    origin=origin,
                    line=number,
                )
            )
            continue
        source = unescape_field(fields[0])
        raw_target = unescape_field(fields[1])
        fstype = fields[2].strip().lower()
        options_text = unescape_field(fields[3])
        freq_text = fields[4] if len(fields) >= 5 else "0"
        passno_text = fields[5] if len(fields) >= 6 else "0"
        if not raw_target.startswith("/"):
            if fstype == "swap":
                target = raw_target
            else:
                target = normalize_target(raw_target)
                findings.append(
                    Finding(
                        code="fstab-relative-target",
                        severity="warning",
                        message="mountpoint {!r} is not absolute; treating it as {}".format(
                            raw_target, target
                        ),
                        target=target,
                        origin=origin,
                        line=number,
                    )
                )
        else:
            target = normalize_target(raw_target)

        try:
            passno = int(passno_text)
        except ValueError:
            findings.append(
                Finding(
                    code="fstab-invalid-passno",
                    severity="error",
                    message="passno {!r} is not an integer".format(passno_text),
                    target=target,
                    origin=origin,
                    line=number,
                )
            )
            passno = 0
        else:
            if passno < 0 or passno > 2:
                findings.append(
                    Finding(
                        code="fstab-invalid-passno",
                        severity="error",
                        message="passno {} is outside the valid range 0..2".format(passno),
                        target=target,
                        origin=origin,
                        line=number,
                    )
                )
                passno = 0

        try:
            freq = int(freq_text)
        except ValueError:
            findings.append(
                Finding(
                    code="fstab-invalid-freq",
                    severity="warning",
                    message="dump frequency {!r} is not an integer".format(freq_text),
                    target=target,
                    origin=origin,
                    line=number,
                )
            )
            freq = 0
        else:
            if freq not in (0, 1):
                findings.append(
                    Finding(
                        code="fstab-invalid-freq",
                        severity="warning",
                        message="dump frequency {} is not 0 or 1".format(freq),
                        target=target,
                        origin=origin,
                        line=number,
                    )
                )
                freq = 0

        definitions.append(
            MountDefinition(
                target=target,
                source=source,
                fstype=fstype,
                options=split_options(options_text),
                passno=passno,
                freq=freq,
                origin=origin,
                line=number,
                kind="fstab",
            )
        )
    return definitions, findings


def load_fstab(root: SafeRoot) -> Tuple[List[MountDefinition], List[Finding]]:
    text = root.read_text(FSTAB_PATH)
    if text is None:
        return [], []
    return parse_fstab(text, FSTAB_ORIGIN)
