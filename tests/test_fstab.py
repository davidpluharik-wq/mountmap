from __future__ import annotations

import unittest

from mountmap.fstab import load_fstab, parse_fstab, split_options, unescape_field
from mountmap.model import normalize_target
from mountmap.root import SafeRoot
from tests.support import write_root


class UnescapeTests(unittest.TestCase):
    def test_whitespace_and_backslash_escapes(self):
        self.assertEqual(unescape_field("/mnt/my\\040disk"), "/mnt/my disk")
        self.assertEqual(unescape_field("/mnt/tab\\011name"), "/mnt/tab\tname")
        self.assertEqual(unescape_field("a\\\\b".replace("\\\\", "\\134")), "a\\b")
        self.assertEqual(unescape_field("C:\\134path"), "C:\\path")

    def test_unknown_escape_left_alone(self):
        self.assertEqual(unescape_field("/mnt/a\\q"), "/mnt/a\\q")
        self.assertEqual(unescape_field("/mnt/a\\04"), "/mnt/a\\04")

    def test_split_options(self):
        self.assertEqual(
            split_options("defaults, noatime ,,nofail"), ["defaults", "noatime", "nofail"]
        )
        self.assertEqual(split_options(""), [])

    def test_normalize_target(self):
        self.assertEqual(normalize_target("/data/"), "/data")
        self.assertEqual(normalize_target("//data//sub/"), "/data/sub")
        self.assertEqual(normalize_target("relative/path"), "/relative/path")
        self.assertEqual(normalize_target("/a/../b"), "/b")
        self.assertEqual(normalize_target("/../.."), "/")


class FstabParserTests(unittest.TestCase):
    def test_valid_lines_and_defaults(self):
        definitions, findings = parse_fstab(
            "# comment\n\n"
            "/dev/sda1 / ext4 defaults 0 1\n"
            "/dev/sdb1 /data xfs noatime,nofail\n"
            "UUID=abc /boot ext4 defaults 0 2 extra\n"
        )
        self.assertEqual(len(definitions), 2)
        self.assertEqual([f.code for f in findings], ["fstab-malformed"])
        first, second = definitions
        self.assertEqual(first.target, "/")
        self.assertEqual(first.source, "/dev/sda1")
        self.assertEqual(first.options, ["defaults"])
        self.assertEqual((first.passno, first.freq), (1, 0))
        self.assertEqual(second.options, ["noatime", "nofail"])
        self.assertEqual((second.passno, second.freq), (0, 0))
        self.assertEqual(second.line, 4)
        self.assertEqual(second.origin, "/etc/fstab")
        self.assertEqual(second.kind, "fstab")

    def test_malformed_too_few_and_too_many_fields(self):
        definitions, findings = parse_fstab("only two\n/dev/sda1 / ext4 defaults 0 1 2 3\n")
        self.assertEqual(definitions, [])
        self.assertEqual([f.code for f in findings], ["fstab-malformed", "fstab-malformed"])
        self.assertEqual([f.line for f in findings], [1, 2])
        self.assertEqual({f.severity for f in findings}, {"warning"})

    def test_escaped_target_and_source(self):
        definitions, findings = parse_fstab("/dev/sdb1 /mnt/my\\040disk ext4 defaults 0 2\n")
        self.assertEqual(findings, [])
        self.assertEqual(definitions[0].target, "/mnt/my disk")
        self.assertEqual(definitions[0].origin, "/etc/fstab")

    def test_relative_target_warns_and_is_normalized(self):
        definitions, findings = parse_fstab("/dev/sda1 data ext4 defaults 0 2\n")
        self.assertEqual(definitions[0].target, "/data")
        self.assertEqual([f.code for f in findings], ["fstab-relative-target"])
        self.assertEqual(findings[0].severity, "warning")

    def test_invalid_passno_text(self):
        definitions, findings = parse_fstab("/dev/sda1 /data ext4 defaults 0 two\n")
        self.assertEqual(definitions[0].passno, 0)
        self.assertEqual([f.code for f in findings], ["fstab-invalid-passno"])
        self.assertEqual(findings[0].severity, "error")
        self.assertEqual(findings[0].line, 1)

    def test_passno_out_of_range(self):
        for value in ("-1", "3", "9"):
            with self.subTest(value=value):
                definitions, findings = parse_fstab(
                    "/dev/sda1 /data ext4 defaults 0 {}\n".format(value)
                )
                self.assertEqual(definitions[0].passno, 0)
                self.assertEqual(
                    [f.code for f in findings if f.severity == "error"], ["fstab-invalid-passno"]
                )

    def test_invalid_freq(self):
        definitions, findings = parse_fstab("/dev/sda1 /data ext4 defaults 2 2\n")
        self.assertEqual(definitions[0].freq, 0)
        self.assertEqual([f.code for f in findings], ["fstab-invalid-freq"])
        self.assertEqual(findings[0].severity, "warning")

    def test_non_integer_freq(self):
        definitions, findings = parse_fstab("/dev/sda1 /data ext4 defaults dump 2\n")
        self.assertEqual(definitions[0].freq, 0)
        self.assertEqual([f.code for f in findings], ["fstab-invalid-freq"])

    def test_lowercases_fstype_and_keeps_source_case(self):
        definitions, _findings = parse_fstab("UUID=AbCd /data EXT4 defaults 0 2\n")
        self.assertEqual(definitions[0].fstype, "ext4")
        self.assertEqual(definitions[0].source, "UUID=AbCd")

    def test_comment_only_and_blank_file(self):
        definitions, findings = parse_fstab("# only a comment\n   \n")
        self.assertEqual(definitions, [])
        self.assertEqual(findings, [])

    def test_load_missing_fstab_is_empty(self):
        root = write_root(dirs=["data"])
        definitions, findings = load_fstab(SafeRoot(str(root)))
        self.assertEqual((definitions, findings), ([], []))

    def test_load_fstab_from_root(self):
        root = write_root(files={"etc/fstab": "/dev/sda1 / ext4 defaults 0 1\n"}, dirs=["data"])
        definitions, findings = load_fstab(SafeRoot(str(root)))
        self.assertEqual(len(definitions), 1)
        self.assertEqual(findings, [])

    def test_load_fstab_through_absolute_symlink(self):
        root = write_root(
            files={"real/fstab": "/dev/sda1 /data ext4 defaults 0 2\n"},
            dirs=["data"],
            links=[("etc/fstab", "/real/fstab")],
        )
        definitions, _findings = load_fstab(SafeRoot(str(root)))
        self.assertEqual(definitions[0].target, "/data")

    def test_swap_line(self):
        definitions, findings = parse_fstab("/dev/sda2 none swap sw 0 0\n")
        self.assertEqual(findings, [])
        self.assertEqual(definitions[0].fstype, "swap")
        self.assertEqual(definitions[0].target, "none")


if __name__ == "__main__":
    unittest.main()
