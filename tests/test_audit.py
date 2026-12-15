from __future__ import annotations

import unittest

from mountmap.audit import explain, is_network, load
from mountmap.model import MountDefinition, MountmapError
from tests.support import clean_root, write_root


def codes(result):
    return {finding.code for finding in result.findings}


def mount_unit(where, source="/dev/sdb1", fstype="ext4", options="defaults,nofail"):
    lines = ["[Mount]"]
    if where is not None:
        lines.append("Where={}".format(where))
    if source is not None:
        lines.append("What={}".format(source))
    if fstype is not None:
        lines.append("Type={}".format(fstype))
    if options is not None:
        lines.append("Options={}".format(options))
    return "\n".join(lines) + "\n"


def automount_unit(where):
    return "[Automount]\nWhere={}\n".format(where)


class BasicAuditTests(unittest.TestCase):
    def test_clean_root(self):
        result = load(str(clean_root()))
        self.assertEqual(result.findings, [])
        self.assertEqual(result.score(), 100)
        self.assertEqual(result.definition_count, 2)
        self.assertEqual(result.as_dict("audit", "test")["summary"]["errors"], 0)

    def test_missing_root_raises(self):
        with self.assertRaises(MountmapError):
            load("/nonexistent/mountmap-root")

    def test_relative_root_argument_is_preserved_in_report(self):
        root = clean_root()
        result = load(str(root))
        self.assertEqual(result.root, str(root))

    def test_is_network(self):
        self.assertTrue(is_network("nfs4", "server:/export"))
        self.assertTrue(is_network("cifs", "//server/share"))
        self.assertTrue(is_network("fuse.sshfs", "user@host:/"))
        self.assertTrue(is_network("ext4", "server:/weird"))
        self.assertFalse(is_network("ext4", "/dev/sdb1"))
        self.assertFalse(is_network("ext4", "UUID=abc"))
        self.assertFalse(is_network("xfs", "LABEL=data"))


class DuplicateTests(unittest.TestCase):
    def test_fstab_and_systemd_duplicate(self):
        root = write_root(
            files={
                "etc/fstab": "/dev/sdb1 /data ext4 defaults,nofail 0 2\n",
                "etc/systemd/system/data.mount": mount_unit("/data", "/dev/sde1"),
            },
            dirs=["data"],
        )
        result = load(str(root))
        self.assertIn("duplicate-target", codes(result))
        duplicate = [f for f in result.findings if f.code == "duplicate-target"][0]
        self.assertEqual(duplicate.severity, "error")
        self.assertEqual(duplicate.target, "/data")
        self.assertIn("/etc/fstab:1", duplicate.message)
        self.assertIn("/etc/systemd/system/data.mount", duplicate.message)
        self.assertEqual(result.score(), 88)

    def test_two_swap_entries_are_not_duplicates(self):
        root = write_root(
            files={
                "etc/fstab": "/dev/sda2 none swap sw 0 0\n/dev/sda3 none swap sw 0 0\n",
            }
        )
        result = load(str(root))
        self.assertNotIn("duplicate-target", codes(result))
        self.assertEqual(result.findings, [])


class NetworkTests(unittest.TestCase):
    def test_network_without_netdev_blocks_boot(self):
        root = write_root(
            files={"etc/fstab": "server:/export /mnt/nfs nfs4 defaults 0 0\n"},
            dirs=["mnt/nfs"],
        )
        result = load(str(root))
        self.assertIn("network-mount-blocking", codes(result))
        self.assertIn("nofail-missing", codes(result))
        blocking = [f for f in result.findings if f.code == "network-mount-blocking"][0]
        self.assertEqual(blocking.severity, "warning")
        self.assertIn("_netdev,nofail", blocking.message)

    def test_netdev_nofail_clean(self):
        root = write_root(
            files={"etc/fstab": "server:/export /mnt/nfs nfs4 defaults,_netdev,nofail 0 0\n"},
            dirs=["mnt/nfs"],
        )
        result = load(str(root))
        self.assertEqual(result.findings, [])

    def test_source_with_colon_is_network(self):
        root = write_root(
            files={"etc/fstab": "backup:/srv/data /mnt/backup auto defaults,_netdev,nofail 0 0\n"},
            dirs=["mnt/backup"],
        )
        result = load(str(root))
        self.assertEqual(result.findings, [])

    def test_x_systemd_automount_suppresses_network_warning(self):
        root = write_root(
            files={
                "etc/fstab": "server:/export /mnt/nfs nfs4 defaults,x-systemd.automount 0 0\n",
            },
            dirs=["mnt/nfs"],
        )
        result = load(str(root))
        self.assertEqual(result.findings, [])

    def test_matching_automount_unit_suppresses_boot_warnings(self):
        root = write_root(
            files={
                "etc/fstab": "/dev/sdc1 /media/usb vfat defaults 0 2\n",
                "etc/systemd/system/media-usb.automount": automount_unit("/media/usb"),
            },
            dirs=["media/usb"],
        )
        result = load(str(root))
        self.assertEqual(result.findings, [])

    def test_noauto_suppresses_network_and_nofail(self):
        root = write_root(
            files={"etc/fstab": "server:/export /mnt/nfs nfs4 defaults,noauto 0 0\n"},
            dirs=["mnt/nfs"],
        )
        result = load(str(root))
        self.assertEqual(result.findings, [])


class NofailTests(unittest.TestCase):
    def test_local_non_essential_mount_without_nofail(self):
        root = write_root(
            files={"etc/fstab": "/dev/sdb1 /data ext4 defaults 0 2\n"},
            dirs=["data"],
        )
        result = load(str(root))
        self.assertEqual(codes(result), {"nofail-missing"})
        finding = result.findings[0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.target, "/data")

    def test_essential_targets_do_not_need_nofail(self):
        root = write_root(
            files={
                "etc/fstab": "UUID=a / ext4 defaults 0 1\n"
                "UUID=b /var ext4 defaults 0 2\n"
                "UUID=c /usr ext4 defaults 0 2\n"
            },
            dirs=["var", "usr"],
        )
        result = load(str(root))
        self.assertEqual(result.findings, [])

    def test_virtual_filesystems_skip_checks(self):
        root = write_root(
            files={
                "etc/fstab": "proc /proc proc defaults 0 0\ntmpfs /run/lock tmpfs defaults 0 0\n",
            }
        )
        result = load(str(root))
        self.assertEqual(result.findings, [])


class PassnoTests(unittest.TestCase):
    def test_root_passno_not_one_warns(self):
        root = write_root(
            files={
                "etc/fstab": "UUID=a / ext4 defaults 0 2\n",
            },
            dirs=[],
        )
        result = load(str(root))
        self.assertIn("root-passno", codes(result))
        self.assertEqual(result.findings[0].severity, "warning")

    def test_root_passno_zero_warns(self):
        root = write_root(files={"etc/fstab": "UUID=a / ext4 defaults 0 0\n"})
        result = load(str(root))
        self.assertIn("root-passno", codes(result))

    def test_non_root_passno_one_is_allowed(self):
        root = write_root(
            files={
                "etc/fstab": "UUID=a / ext4 defaults 0 1\n/dev/sdb1 /data ext4 defaults,nofail 0 1\n",
            },
            dirs=["data"],
        )
        result = load(str(root))
        self.assertEqual(result.findings, [])

    def test_invalid_passno_from_parser(self):
        root = write_root(files={"etc/fstab": "UUID=a / ext4 defaults 0 5\n"})
        result = load(str(root))
        self.assertIn("fstab-invalid-passno", codes(result))
        self.assertIn(
            "fstab-invalid-passno", {f.code for f in result.findings if f.severity == "error"}
        )


class MountpointTests(unittest.TestCase):
    def test_missing_local_mountpoint_is_error(self):
        root = write_root(
            files={"etc/fstab": "/dev/sdb1 /data ext4 defaults,nofail 0 2\n"},
        )
        result = load(str(root))
        self.assertEqual(codes(result), {"mountpoint-missing"})
        self.assertEqual(result.findings[0].severity, "error")

    def test_missing_network_mountpoint_is_warning(self):
        root = write_root(
            files={
                "etc/fstab": "server:/export /mnt/nfs nfs4 defaults,_netdev,nofail 0 0\n",
            },
        )
        result = load(str(root))
        self.assertEqual(codes(result), {"mountpoint-missing"})
        self.assertEqual(result.findings[0].severity, "warning")

    def test_noauto_still_checks_mountpoint(self):
        root = write_root(files={"etc/fstab": "server:/export /mnt/nfs nfs4 defaults,noauto 0 0\n"})
        result = load(str(root))
        self.assertIn("mountpoint-missing", codes(result))

    def test_absolute_symlink_mountpoint_resolves_inside_root(self):
        root = write_root(
            files={"etc/fstab": "/dev/sdb1 /mnt/sneaky ext4 defaults,nofail 0 2\n"},
            dirs=["mnt", "outside"],
            links=[("mnt/sneaky", "/outside")],
        )
        result = load(str(root))
        self.assertEqual(result.findings, [])

    def test_symlink_to_missing_inside_root_is_error(self):
        root = write_root(
            files={"etc/fstab": "/dev/sdb1 /mnt/sneaky ext4 defaults,nofail 0 2\n"},
            dirs=["mnt"],
            links=[("mnt/sneaky", "/does/not/exist")],
        )
        result = load(str(root))
        self.assertEqual(codes(result), {"mountpoint-missing"})
        self.assertEqual(result.findings[0].severity, "error")

    def test_symlink_loop_mountpoint(self):
        root = write_root(
            files={"etc/fstab": "/dev/sdb1 /mnt/a ext4 defaults,nofail 0 2\n"},
            dirs=["mnt"],
            links=[("mnt/a", "b"), ("mnt/b", "a")],
        )
        result = load(str(root))
        self.assertIn("mountpoint-loop", codes(result))
        loop = [f for f in result.findings if f.code == "mountpoint-loop"][0]
        self.assertEqual(loop.severity, "error")

    def test_root_mountpoint_never_missing(self):
        root = write_root(files={"etc/fstab": "UUID=a / ext4 defaults 0 1\n"})
        result = load(str(root))
        self.assertEqual(result.findings, [])


class UnitAuditTests(unittest.TestCase):
    def test_matching_automount_suppresses_nofail_warning(self):
        root = write_root(
            files={
                "etc/systemd/system/data.mount": mount_unit("/data", options="defaults"),
                "etc/systemd/system/data.automount": automount_unit("/data"),
            },
            dirs=["data"],
        )
        result = load(str(root))
        self.assertEqual(result.findings, [])
        self.assertEqual(result.automounts_total, 1)

    def test_mount_without_automount_warns_nofail(self):
        root = write_root(
            files={"etc/systemd/system/data.mount": mount_unit("/data", options="defaults")},
            dirs=["data"],
        )
        result = load(str(root))
        self.assertEqual(codes(result), {"nofail-missing"})

    def test_dangling_automount(self):
        root = write_root(
            files={"etc/systemd/system/scratch.automount": automount_unit("/scratch")}
        )
        result = load(str(root))
        self.assertEqual(codes(result), {"dangling-automount"})
        finding = result.findings[0]
        self.assertEqual(finding.severity, "warning")
        self.assertEqual(finding.target, "/scratch")
        self.assertEqual(finding.origin, "/etc/systemd/system/scratch.automount")

    def test_missing_source_and_type_findings(self):
        root = write_root(
            files={
                "etc/systemd/system/data.mount": "[Mount]\nWhere=/data\nOptions=defaults,nofail\n"
            },
            dirs=["data"],
        )
        result = load(str(root))
        self.assertIn("unit-missing-source", codes(result))
        self.assertIn("unit-missing-type", codes(result))
        source_error = [f for f in result.findings if f.code == "unit-missing-source"][0]
        self.assertEqual(source_error.severity, "error")

    def test_unit_malformed_and_fstab_malformed(self):
        root = write_root(
            files={
                "etc/fstab": "bad\n",
                "etc/systemd/system/data.mount": "[Mount]\nbad line\nWhere=/data\n"
                "What=/dev/sdb1\nType=ext4\nOptions=defaults,nofail\n",
            },
            dirs=["data"],
        )
        result = load(str(root))
        self.assertEqual(codes(result), {"fstab-malformed", "unit-malformed"})

    def test_masked_unit_is_not_reported(self):
        root = write_root(
            files={
                "usr/lib/systemd/system/old.mount": mount_unit("/old"),
                "etc/systemd/system/old.mount": "",
                "etc/systemd/system/bad.mount": mount_unit("/bad", source=None),
            },
            links=[("etc/systemd/system/bad.mount", "/dev/null")],
        )
        result = load(str(root))
        self.assertEqual(result.findings, [])


class ExplainTests(unittest.TestCase):
    def test_explain_filters_to_target(self):
        root = write_root(
            files={
                "etc/fstab": "/dev/sdb1 /data ext4 defaults,nofail 0 2\n",
                "etc/systemd/system/data.mount": mount_unit("/data", "/dev/sde1"),
            },
            dirs=["data"],
        )
        result = explain(str(root), "/data")
        self.assertEqual(result.target, "/data")
        self.assertEqual(codes(result), {"duplicate-target"})
        self.assertEqual(len(result.entries["/data"].definitions), 2)

    def test_explain_accepts_relative_target(self):
        result = explain(str(clean_root()), "data")
        self.assertEqual(result.target, "/data")
        self.assertEqual(result.findings, [])

    def test_explain_unknown_target_raises(self):
        with self.assertRaises(MountmapError):
            explain(str(clean_root()), "/nope")

    def test_explain_dangling_automount_target_raises(self):
        root = write_root(
            files={"etc/systemd/system/scratch.automount": automount_unit("/scratch")}
        )
        with self.assertRaises(MountmapError):
            explain(str(root), "/scratch")


class ModelTests(unittest.TestCase):
    def test_has_option(self):
        definition = MountDefinition(
            target="/data",
            source="/dev/sdb1",
            fstype="ext4",
            options=["defaults", "x-systemd.device-timeout=10s"],
        )
        self.assertTrue(definition.has_option("defaults"))
        self.assertTrue(definition.has_option("x-systemd.device-timeout"))
        self.assertFalse(definition.has_option("nofail"))

    def test_score_floor_is_zero(self):
        root = write_root(files={"etc/fstab": "bad\n" * 60})
        result = load(str(root))
        self.assertEqual(result.score(), 0)

    def test_json_shape(self):
        result = explain(str(clean_root()), "/data")
        payload = result.as_dict("explain", "0.1.0", include_mounts=False)
        self.assertEqual(payload["command"], "explain")
        self.assertEqual(payload["target"], "/data")
        self.assertEqual(payload["mount"]["target"], "/data")
        self.assertEqual(payload["version"], "0.1.0")
        self.assertIn("definitions", payload["mount"])

    def test_symlink_escape_never_reads_host_file(self):
        root = write_root(
            files={"etc/fstab": "/dev/sdb1 /mnt/x ext4 defaults,nofail 0 2\n"},
            dirs=["mnt"],
            links=[("mnt/x", "/etc/passwd")],
        )
        result = load(str(root))
        self.assertIn("mountpoint-missing", codes(result))
        self.assertNotIn("hostname", str(result.as_dict("audit", "test")))


if __name__ == "__main__":
    unittest.main()
