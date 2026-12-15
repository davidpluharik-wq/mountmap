"""Root-confined path resolution for a staged Linux root.

Absolute symlinks are interpreted as relative to the image root, ``..`` is clamped at
the root and symlink expansion stops after a fixed number of hops. Nothing outside the
staged root can be read through a crafted link.
"""

from __future__ import annotations

import os
import stat
from pathlib import Path
from typing import List, Optional, Tuple

from .model import MountmapError

MAX_SYMLINK_HOPS = 40


class RootLoopError(Exception):
    """Raised when symlink expansion inside the root does not terminate."""


class SafeRoot:
    def __init__(self, root_arg: str) -> None:
        candidate = Path(root_arg).expanduser()
        if not candidate.exists():
            raise MountmapError("root does not exist: {}".format(root_arg))
        if not candidate.is_dir():
            raise MountmapError("root is not a directory: {}".format(root_arg))
        self.root = candidate.resolve()

    def resolve(self, virtual: str) -> str:
        """Resolve a virtual absolute path inside the root and return its virtual form."""
        queue: List[str] = virtual.split("/")
        stack: List[str] = []
        hops = 0
        while queue:
            part = queue.pop(0)
            if part == "" or part == ".":
                continue
            if part == "..":
                if stack:
                    stack.pop()
                continue
            candidate = self.root.joinpath(*stack, part)
            try:
                info = os.lstat(candidate)
            except OSError:
                stack.append(part)
                continue
            if stat.S_ISLNK(info.st_mode):
                hops += 1
                if hops > MAX_SYMLINK_HOPS:
                    raise RootLoopError("too many symlink hops resolving {}".format(virtual))
                try:
                    link_target = os.readlink(candidate)
                except OSError:
                    stack.append(part)
                    continue
                parts = link_target.split("/")
                if link_target.startswith("/"):
                    stack = []
                queue = parts + queue
                continue
            stack.append(part)
        return "/" + "/".join(stack)

    def host(self, virtual: str) -> Path:
        resolved = self.resolve(virtual)
        return self.root.joinpath(*[part for part in resolved.split("/") if part])

    def is_dir(self, virtual: str) -> bool:
        try:
            target = self.host(virtual)
            return target.is_dir()
        except RootLoopError:
            raise
        except OSError:
            return False

    def is_file(self, virtual: str) -> bool:
        try:
            target = self.host(virtual)
            return target.is_file()
        except RootLoopError:
            raise
        except OSError:
            return False

    def read_text(self, virtual: str, limit: int = 2 * 1024 * 1024) -> Optional[str]:
        try:
            target = self.host(virtual)
        except RootLoopError:
            return None
        try:
            info = os.lstat(target)
        except OSError:
            return None
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            return None
        try:
            data = target.read_bytes()
        except OSError:
            return None
        return data.decode("utf-8", errors="replace")

    def list_dir(self, virtual: str) -> List[str]:
        try:
            target = self.host(virtual)
        except RootLoopError:
            return []
        if not target.is_dir():
            return []
        try:
            return sorted(os.listdir(target))
        except OSError:
            return []

    def raw_lstat(self, virtual: str) -> Optional[Tuple[str, os.stat_result]]:
        """Return (host path, lstat) without following the final symlink."""
        resolved_parent = self.resolve(_parent(virtual))
        name = virtual.rstrip("/").rsplit("/", 1)[-1]
        host = self.root.joinpath(*[part for part in resolved_parent.split("/") if part], name)
        try:
            return str(host), os.lstat(host)
        except OSError:
            return None


def _parent(virtual: str) -> str:
    stripped = virtual.rstrip("/")
    if "/" not in stripped:
        return "/"
    parent = stripped.rsplit("/", 1)[0]
    return parent or "/"
