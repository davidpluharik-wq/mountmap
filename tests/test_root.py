from __future__ import annotations

import os
import unittest

from mountmap.model import MountmapError
from mountmap.root import RootLoopError, SafeRoot
from tests.support import write_root


class SafeRootTests(unittest.TestCase):
    def test_missing_root(self):
        with self.assertRaises(MountmapError):
            SafeRoot("/nonexistent/mountmap-root")

    def test_file_root(self):
        root = write_root(files={"etc/fstab": ""})
        with self.assertRaises(MountmapError):
            SafeRoot(str(root / "etc/fstab"))

    def test_plain_resolution_and_clamping(self):
        root = write_root(dirs=["data"])
        safe = SafeRoot(str(root))
        self.assertEqual(safe.resolve("/data"), "/data")
        self.assertEqual(safe.resolve("/../../data"), "/data")
        self.assertEqual(safe.resolve("/data/../etc/.."), "/")
        self.assertTrue(safe.is_dir("/data"))
        self.assertFalse(safe.is_dir("/missing"))

    def test_absolute_symlink_is_interpreted_inside_root(self):
        root = write_root(files={"etc/fstab": "x\n"}, dirs=["mnt"], links=[("mnt/etc", "/etc")])
        safe = SafeRoot(str(root))
        self.assertEqual(safe.resolve("/mnt/etc/fstab"), "/etc/fstab")
        self.assertEqual(safe.host("/mnt/etc/fstab"), root / "etc" / "fstab")
        self.assertTrue(safe.is_dir("/mnt/etc"))

    def test_relative_symlink(self):
        root = write_root(
            files={"srv/real/file": "ok"},
            links=[("srv/link", "real"), ("srv/other", "../srv/real")],
        )
        safe = SafeRoot(str(root))
        self.assertEqual(safe.resolve("/srv/link/file"), "/srv/real/file")
        self.assertEqual(safe.resolve("/srv/other/file"), "/srv/real/file")

    def test_symlink_to_host_absolute_file_stays_inside_root(self):
        root = write_root(links=[("escape", "/etc/passwd")])
        safe = SafeRoot(str(root))
        self.assertEqual(safe.resolve("/escape"), "/etc/passwd")
        self.assertFalse(safe.is_file("/escape"))
        self.assertIsNone(safe.read_text("/escape"))
        self.assertTrue(str(safe.host("/escape")).startswith(str(root)))

    def test_symlink_loop_raises(self):
        root = write_root(links=[("a", "b"), ("b", "a")])
        safe = SafeRoot(str(root))
        with self.assertRaises(RootLoopError):
            safe.resolve("/a")
        with self.assertRaises(RootLoopError):
            safe.is_dir("/a")

    def test_broken_symlink_does_not_escape(self):
        root = write_root(links=[("mnt", "../../../outside")])
        safe = SafeRoot(str(root))
        self.assertEqual(safe.resolve("/mnt"), "/outside")
        self.assertFalse(safe.is_dir("/mnt"))

    def test_symlinked_directory_traversal_stays_inside(self):
        root = write_root(dirs=["real/sub"], links=[("alias", "real")])
        safe = SafeRoot(str(root))
        self.assertTrue(safe.is_dir("/alias/sub"))
        self.assertEqual(safe.list_dir("/alias"), ["sub"])

    def test_list_dir_missing_returns_empty(self):
        root = write_root(dirs=["data"])
        safe = SafeRoot(str(root))
        self.assertEqual(safe.list_dir("/nope"), [])
        self.assertEqual(safe.list_dir("/data"), [])

    def test_symlink_chain_within_limit(self):
        links = [("l0", "/data")]
        for index in range(1, 15):
            links.append(("l{}".format(index), "/l{}".format(index - 1)))
        root = write_root(dirs=["data"], links=links)
        safe = SafeRoot(str(root))
        self.assertEqual(safe.resolve("/l14"), "/data")

    def test_symlink_chain_over_limit(self):
        links = []
        for index in range(1, 45):
            links.append(("c{}".format(index), "/c{}".format(index - 1)))
        links.append(("c0", "/data"))
        root = write_root(dirs=["data"], links=links)
        safe = SafeRoot(str(root))
        with self.assertRaises(RootLoopError):
            safe.resolve("/c44")

    def test_relative_symlink_encoded_os_path(self):
        root = write_root(dirs=["data"])
        os.symlink("data", root / "d")
        safe = SafeRoot(str(root))
        self.assertTrue(safe.is_dir("/d"))
        self.assertEqual(safe.resolve("/d"), "/data")


if __name__ == "__main__":
    unittest.main()
