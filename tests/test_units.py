from __future__ import annotations

import unittest

from mountmap.root import SafeRoot
from mountmap.units import (
    build_unit_mounts,
    load_units,
    parse_unit,
    unescape_unit_name,
)
from tests.support import write_root

MOUNT_BODY = """\
# comment
[Mount]
What=/dev/sdb1
Where=/data
Type=ext4
Options=defaults,nofail
"""


class UnitNameTests(unittest.TestCase):
    def test_dashes_become_slashes(self):
        self.assertEqual(unescape_unit_name("srv-data.mount"), "/srv/data")
        self.assertEqual(unescape_unit_name("var-log.mount"), "/var/log")

    def test_root_mount_unit(self):
        self.assertEqual(unescape_unit_name("-.mount"), "/")

    def test_hex_escapes(self):
        self.assertEqual(unescape_unit_name("srv-data\\x2darchive.mount"), "/srv/data-archive")
        self.assertEqual(unescape_unit_name("mnt\\x20disk.mount"), "/mnt disk")

    def test_automount_suffix(self):
        self.assertEqual(unescape_unit_name("media-usb.automount"), "/media/usb")


class ParseUnitTests(unittest.TestCase):
    def test_sections_and_comments(self):
        unit = parse_unit("data.mount", "mount", "/etc/systemd/system/data.mount", MOUNT_BODY)
        self.assertEqual(unit.values["mount.what"], "/dev/sdb1")
        self.assertEqual(unit.values["mount.type"], "ext4")
        self.assertEqual(unit.values["mount.options"], "defaults,nofail")
        self.assertEqual(unit.malformed, [])

    def test_malformed_line_is_recorded_with_number(self):
        text = "[Mount]\nnot-a-pair\nWhat=/dev/sdb1\n=empty\n"
        unit = parse_unit("x.mount", "mount", "/etc/systemd/system/x.mount", text)
        self.assertEqual([line for line, _ in unit.malformed], [2, 4])
        self.assertEqual(unit.values["mount.what"], "/dev/sdb1")

    def test_semicolon_and_hash_comments(self):
        unit = parse_unit("a.mount", "mount", "/x", "; c\n# c\n[Mount]\nWhat=/dev/a\n")
        self.assertEqual(unit.values, {"mount.what": "/dev/a"})

    def test_later_section_value_wins(self):
        text = "[Mount]\nWhat=/dev/a\n[Mount]\nWhat=/dev/b\n"
        unit = parse_unit("a.mount", "mount", "/x", text)
        self.assertEqual(unit.values["mount.what"], "/dev/b")


class UnitLoaderTests(unittest.TestCase):
    def test_shadowing_prefers_earlier_directory(self):
        root = write_root(
            files={
                "usr/lib/systemd/system/data.mount": "[Mount]\nWhat=/dev/old\nWhere=/old\n",
                "etc/systemd/system/data.mount": MOUNT_BODY,
            }
        )
        units, findings = load_units(SafeRoot(str(root)))
        self.assertEqual(findings, [])
        self.assertEqual(len(units), 1)
        self.assertEqual(units[0].path, "/etc/systemd/system/data.mount")
        self.assertEqual(units[0].values["mount.what"], "/dev/sdb1")

    def test_run_and_usr_local_precedence(self):
        root = write_root(
            files={
                "usr/lib/systemd/system/a.mount": "[Mount]\nWhat=/dev/usr\n",
                "usr/local/lib/systemd/system/a.mount": "[Mount]\nWhat=/dev/local\n",
                "run/systemd/system/a.mount": "[Mount]\nWhat=/dev/run\n",
            }
        )
        units, _findings = load_units(SafeRoot(str(root)))
        self.assertEqual(units[0].values["mount.what"], "/dev/run")

    def test_empty_file_masks_lower_unit(self):
        root = write_root(
            files={
                "usr/lib/systemd/system/legacy.mount": "[Mount]\nWhat=/dev/sdf\n",
                "etc/systemd/system/legacy.mount": "",
            }
        )
        units, _findings = load_units(SafeRoot(str(root)))
        self.assertEqual(units, [])

    def test_symlink_to_dev_null_masks(self):
        root = write_root(
            files={"usr/lib/systemd/system/legacy.mount": "[Mount]\nWhat=/dev/sdf\n"},
            links=[("etc/systemd/system/legacy.mount", "/dev/null")],
        )
        units, _findings = load_units(SafeRoot(str(root)))
        self.assertEqual(units, [])

    def test_regular_files_only_for_mount_suffixes(self):
        root = write_root(
            files={
                "etc/systemd/system/app.service": "[Service]\nExecStart=/bin/true\n",
                "etc/systemd/system/data.mount": MOUNT_BODY,
                "etc/systemd/system/data.automount": "[Automount]\nWhere=/data\n",
                "etc/systemd/system/readme.txt": "ignored\n",
            }
        )
        units, _findings = load_units(SafeRoot(str(root)))
        self.assertEqual([unit.name for unit in units], ["data.automount", "data.mount"])

    def test_missing_unit_directories(self):
        root = write_root(files={"etc/fstab": ""})
        units, findings = load_units(SafeRoot(str(root)))
        self.assertEqual((units, findings), ([], []))

    def test_unit_through_in_root_symlink(self):
        root = write_root(
            files={"srv/units/real.mount": MOUNT_BODY},
            links=[("etc/systemd/system/data.mount", "/srv/units/real.mount")],
        )
        units, _findings = load_units(SafeRoot(str(root)))
        self.assertEqual(len(units), 1)
        self.assertEqual(units[0].path, "/etc/systemd/system/data.mount")


class BuildUnitMountsTests(unittest.TestCase):
    def test_mount_unit(self):
        unit = parse_unit("data.mount", "mount", "/etc/systemd/system/data.mount", MOUNT_BODY)
        definitions, automounts, findings = build_unit_mounts([unit])
        self.assertEqual((automounts, findings), ({}, []))
        self.assertEqual(definitions[0].target, "/data")
        self.assertEqual(definitions[0].source, "/dev/sdb1")
        self.assertEqual(definitions[0].fstype, "ext4")
        self.assertEqual(definitions[0].options, ["defaults", "nofail"])
        self.assertEqual(definitions[0].kind, "mount")
        self.assertEqual(definitions[0].origin, "/etc/systemd/system/data.mount")

    def test_where_defaults_to_unit_name(self):
        unit = parse_unit(
            "srv-data.mount",
            "mount",
            "/etc/systemd/system/srv-data.mount",
            "[Mount]\nWhat=/dev/sdb1\nType=ext4\n",
        )
        definitions, _automounts, findings = build_unit_mounts([unit])
        self.assertEqual(definitions[0].target, "/srv/data")
        self.assertEqual(findings, [])

    def test_missing_source_is_error(self):
        unit = parse_unit(
            "data.mount",
            "mount",
            "/etc/systemd/system/data.mount",
            "[Mount]\nWhere=/data\nType=ext4\n",
        )
        definitions, _automounts, findings = build_unit_mounts([unit])
        self.assertEqual([f.code for f in findings], ["unit-missing-source"])
        self.assertEqual(findings[0].severity, "error")
        self.assertEqual(findings[0].target, "/data")
        self.assertEqual(definitions[0].source, "")

    def test_missing_type_is_warning(self):
        unit = parse_unit(
            "data.mount",
            "mount",
            "/etc/systemd/system/data.mount",
            "[Mount]\nWhere=/data\nWhat=/dev/sdb1\n",
        )
        definitions, _automounts, findings = build_unit_mounts([unit])
        self.assertEqual([f.code for f in findings], ["unit-missing-type"])
        self.assertEqual(findings[0].severity, "warning")
        self.assertEqual(definitions[0].fstype, "auto")

    def test_missing_options_defaults(self):
        unit = parse_unit(
            "data.mount",
            "mount",
            "/etc/systemd/system/data.mount",
            "[Mount]\nWhere=/data\nWhat=/dev/sdb1\nType=ext4\n",
        )
        definitions, _automounts, _findings = build_unit_mounts([unit])
        self.assertEqual(definitions[0].options, ["defaults"])

    def test_relative_where_is_error(self):
        unit = parse_unit(
            "data.mount",
            "mount",
            "/etc/systemd/system/data.mount",
            "[Mount]\nWhere=data\nWhat=/dev/sdb1\nType=ext4\n",
        )
        definitions, _automounts, findings = build_unit_mounts([unit])
        self.assertEqual([f.code for f in findings], ["unit-invalid-where"])
        self.assertEqual(findings[0].severity, "error")
        self.assertEqual(definitions[0].target, "/data")

    def test_automount_where_and_fallback(self):
        with_where = parse_unit(
            "archive.automount",
            "automount",
            "/etc/systemd/system/archive.automount",
            "[Automount]\nWhere=/srv/archive\n",
        )
        without_where = parse_unit(
            "media-usb.automount",
            "automount",
            "/etc/systemd/system/media-usb.automount",
            "[Automount]\nTimeoutIdleSec=10\n",
        )
        definitions, automounts, findings = build_unit_mounts([with_where, without_where])
        self.assertEqual(definitions, [])
        self.assertEqual(findings, [])
        self.assertEqual(
            automounts,
            {
                "/srv/archive": "/etc/systemd/system/archive.automount",
                "/media/usb": "/etc/systemd/system/media-usb.automount",
            },
        )

    def test_malformed_unit_line_becomes_warning(self):
        unit = parse_unit(
            "data.mount",
            "mount",
            "/etc/systemd/system/data.mount",
            "[Mount]\nWhat=/dev/sdb1\nWhere=/data\nType=ext4\nbroken\n",
        )
        _definitions, _automounts, findings = build_unit_mounts([unit])
        self.assertEqual([f.code for f in findings], ["unit-malformed"])
        self.assertEqual(findings[0].severity, "warning")
        self.assertEqual(findings[0].origin, "/etc/systemd/system/data.mount")
        self.assertEqual(findings[0].line, 5)

    def test_unknown_sections_ignored(self):
        unit = parse_unit(
            "data.mount",
            "mount",
            "/etc/systemd/system/data.mount",
            "[Unit]\nDescription=x\n[Mount]\nWhat=/dev/sdb1\nWhere=/data\nType=ext4\n",
        )
        definitions, _automounts, findings = build_unit_mounts([unit])
        self.assertEqual(findings, [])
        self.assertEqual(definitions[0].target, "/data")


if __name__ == "__main__":
    unittest.main()
