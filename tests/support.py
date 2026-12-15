from __future__ import annotations

import os
import tempfile
from pathlib import Path
from typing import Dict, Iterable, Optional, Tuple


def write_root(
    files: Optional[Dict[str, str]] = None,
    dirs: Iterable[str] = (),
    links: Iterable[Tuple[str, str]] = (),
) -> Path:
    root = Path(tempfile.mkdtemp(prefix="mountmap-test-"))
    for relative in dirs:
        (root / relative).mkdir(parents=True, exist_ok=True)
    for relative, text in (files or {}).items():
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    for relative, target in links:
        path = root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        if path.exists() or path.is_symlink():
            path.unlink()
        os.symlink(target, path)
    return root


def clean_root() -> Path:
    """A staged root with one healthy local mount and no findings."""
    return write_root(
        files={
            "etc/fstab": "UUID=aaaa-bbbb / ext4 defaults 0 1\n"
            "/dev/sdb1 /data ext4 defaults,nofail 0 2\n"
        },
        dirs=["data"],
    )
