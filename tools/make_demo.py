#!/usr/bin/env python3
"""Generate examples/demo-root, a synthetic staged Linux root with real mount hazards.

The tree is synthetic: one fstab, a few systemd mount/automount units, mountpoint
directories and one masked unit. It contains no host configuration.

    python tools/make_demo.py
    python tools/make_demo.py --check
"""

from __future__ import annotations

import argparse
import os
import stat
import tempfile
from pathlib import Path
from typing import Dict, List, Tuple

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_OUT = ROOT / "examples" / "demo-root"

FILES: Dict[str, str] = {
    "etc/fstab": """\
# /etc/fstab: synthetic example for mountmap
UUID=1111-2222 / ext4 defaults 0 1
/dev/sdb1 /data ext4 defaults,nofail 0 2
/dev/sdc1 /media/usb vfat defaults 0 2
server:/export /mnt/nfs nfs4 defaults 0 0
/dev/sdd1 /srv/app ext4 defaults,nofail 0 1
bad line
""",
    "etc/systemd/system/data.mount": """\
[Mount]
What=/dev/sde1
Where=/data
Type=ext4
Options=defaults,nofail
""",
    "etc/systemd/system/archive.mount": """\
[Mount]
What=/dev/vg/archive
Where=/srv/archive
Type=xfs
Options=defaults,nofail
""",
    "etc/systemd/system/archive.automount": """\
[Automount]
Where=/srv/archive
""",
    "etc/systemd/system/media-usb.automount": """\
[Automount]
Where=/media/usb
""",
    "etc/systemd/system/scratch.automount": """\
[Automount]
Where=/scratch
""",
    "usr/lib/systemd/system/srv-nfs.mount": """\
[Mount]
What=10.0.0.5:/exports
Where=/srv/nfs
Type=nfs
Options=defaults
""",
    "usr/lib/systemd/system/data.mount": """\
[Mount]
What=/dev/sdz1
Where=/srv/shadowed
Type=ext4
Options=defaults
""",
    # An empty or /dev/null unit must be masked; this one shadows nothing visible.
    "usr/lib/systemd/system/legacy.mount": """\
[Mount]
What=/dev/sdf1
Where=/legacy
Type=ext4
Options=defaults
""",
}

DIRS: List[str] = [
    "data",
    "media/usb",
    "mnt",
    "srv/app",
    "usr/lib/systemd/system",
]

# (relative link path, literal link target). Absolute targets resolve inside the root.
LINKS: List[Tuple[str, str]] = [
    ("etc/systemd/system/legacy.mount", "/dev/null"),
]


def write_file(path: Path, content: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")
    os.chmod(path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)


def make_root(out: Path) -> None:
    if out.exists():
        for entry in sorted(out.rglob("*"), reverse=True):
            if entry.is_symlink() or entry.is_file():
                entry.unlink()
            elif entry.is_dir():
                entry.rmdir()
        out.rmdir()
    out.mkdir(parents=True)
    for relative in DIRS:
        marker = out / relative / ".gitkeep"
        marker.parent.mkdir(parents=True, exist_ok=True)
        marker.write_text("", encoding="utf-8")
    for relative, content in sorted(FILES.items()):
        write_file(out / relative, content)
    for relative, target in LINKS:
        link_path = out / relative
        link_path.parent.mkdir(parents=True, exist_ok=True)
        if link_path.exists() or link_path.is_symlink():
            link_path.unlink()
        os.symlink(target, link_path)


def snapshot(root: Path) -> Dict[str, Tuple[str, object]]:
    entries: Dict[str, Tuple[str, object]] = {}
    for path in sorted(root.rglob("*")):
        relative = path.relative_to(root).as_posix()
        if path.is_symlink():
            entries[relative] = ("link", os.readlink(path))
        elif path.is_dir():
            entries[relative] = ("dir", None)
        else:
            entries[relative] = ("file", path.read_bytes())
    return entries


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate the mountmap demo root.")
    parser.add_argument("--out", default=str(DEFAULT_OUT), help="output directory")
    parser.add_argument("--check", action="store_true", help="verify instead of writing")
    args = parser.parse_args()
    out = Path(args.out)
    if args.check:
        if not out.exists():
            print("{} does not exist; run tools/make_demo.py".format(out))
            return 1
        with tempfile.TemporaryDirectory(prefix="mountmap-demo-") as tmp:
            expected_root = Path(tmp) / "demo-root"
            make_root(expected_root)
            expected = snapshot(expected_root)
        actual = snapshot(out)
        if actual != expected:
            for name in sorted(set(expected) - set(actual)):
                print("missing    {}".format(name))
            for name in sorted(set(actual) - set(expected)):
                print("unexpected {}".format(name))
            for name in sorted(set(expected) & set(actual)):
                if expected[name] != actual[name]:
                    print("changed    {}".format(name))
            print("{} is out of date; run tools/make_demo.py".format(out))
            return 1
        print(
            "{} is up to date ({} files, {} dirs, {} links)".format(
                out, len(FILES), len(DIRS), len(LINKS)
            )
        )
        return 0
    make_root(out)
    print("wrote {} ({} files, {} dirs, {} links)".format(out, len(FILES), len(DIRS), len(LINKS)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
