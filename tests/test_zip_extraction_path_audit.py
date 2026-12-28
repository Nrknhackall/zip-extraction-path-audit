import json
import stat
import struct
import subprocess
import sys
import tempfile
import unittest
import zipfile
import zlib
from pathlib import Path
from unittest.mock import patch
from zip_extraction_path_audit import audit_archive

ROOT = Path(__file__).resolve().parents[1]

class ZipPathAuditTests(unittest.TestCase):
    def make_zip(self, path, entries):
        with zipfile.ZipFile(path, 'w') as archive:
            for name, data in entries:
                archive.writestr(name, data)

    def make_zip_with_raw_filename(self, path, raw_name):
        data = b'x'
        crc = zlib.crc32(data)
        local = struct.pack('<IHHHHHIIIHH', 0x04034B50, 20, 0, 0, 0, 0, crc, 1, 1, len(raw_name), 0) + raw_name + data
        central = struct.pack('<IHHHHHHIIIHHHHHII', 0x02014B50, 20, 20, 0, 0, 0, 0, crc, 1, 1, len(raw_name), 0, 0, 0, 0, 0, 0) + raw_name
        end = struct.pack('<IHHHHIIH', 0x06054B50, 0, 0, 1, 1, len(central), len(local), 0)
        path.write_bytes(local + central + end)

    def test_nul_byte_does_not_hide_traversal_in_raw_zip_name(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'nul-name.zip'
            self.make_zip_with_raw_filename(p, b'safe\x00/../escape.txt')
            codes = [issue.code for issue in audit_archive(p).issues]
            self.assertIn('nul_byte_in_path', codes)
            self.assertIn('path_traversal', codes)

    def test_normal_archive_paths_are_clean(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'clean.zip'; self.make_zip(p, [('folder/file.txt', 'data'), ('other.bin', 'x')])
            self.assertEqual(audit_archive(p).issues, [])

    def test_parent_traversal_and_backslash_traversal(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'unsafe.zip'; self.make_zip(p, [('../escape.txt', 'x'), ('..\\outside.txt', 'x'), ('safe/../../escape', 'x')])
            codes = [i.code for i in audit_archive(p).issues]
            self.assertEqual(codes.count('path_traversal'), 3)

    def test_absolute_posix_and_windows_drive_paths(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'absolute.zip'; self.make_zip(p, [('/rooted', 'x'), ('C:\\temp\\x', 'x')])
            codes = [i.code for i in audit_archive(p).issues]
            self.assertEqual(codes.count('absolute_path'), 2)

    def test_windows_alternate_data_stream_path_is_detected(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'streams.zip'
            self.make_zip(p, [('report.txt:hidden', 'x'), ('C:\\temp\\normal.txt', 'x'), ('normal.txt', 'x')])
            codes = [issue.code for issue in audit_archive(p).issues]
            self.assertEqual(codes.count('windows_alternate_data_stream'), 1)

    def test_windows_reserved_device_names_are_detected_in_any_component(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'devices.zip'
            self.make_zip(p, [('CON', 'x'), ('NUL.txt', 'x'), ('safe/COM¹.log', 'x'), ('conifer.txt', 'x'), ('COM10.txt', 'x')])
            codes = [issue.code for issue in audit_archive(p).issues]
            self.assertEqual(codes.count('windows_reserved_device_name'), 3)

    def test_windows_case_and_trailing_dot_collisions(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'collision.zip'; self.make_zip(p, [('Data/File.txt', '1'), ('data/file.TXT', '2'), ('name.', 'a'), ('name', 'b')])
            codes = [i.code for i in audit_archive(p).issues]
            self.assertEqual(codes.count('duplicate_windows_target'), 2)

    def test_file_and_descendant_targets_conflict_in_either_order(self):
        cases = [
            [('cache', 'file'), ('cache/item.txt', 'child')],
            [('cache/item.txt', 'child'), ('cache', 'file')],
            [('Cache. ', 'file'), ('cache/item.txt', 'child')],
        ]
        for index, entries in enumerate(cases):
            with self.subTest(entries=entries), tempfile.TemporaryDirectory() as td:
                p = Path(td) / f'conflict-{index}.zip'; self.make_zip(p, entries)
                report = audit_archive(p)
                self.assertEqual(
                    [(issue.entry, issue.code) for issue in report.issues],
                    [(2, 'file_directory_conflict')],
                )

    def test_directory_entries_can_have_children(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'directory.zip'
            self.make_zip(p, [('cache/', ''), ('cache/item.txt', 'child')])
            self.assertEqual(audit_archive(p).issues, [])

            p = Path(td) / 'windows-directory.zip'
            self.make_zip(p, [('cache\\', ''), ('cache\\item.txt', 'child')])
            self.assertEqual(audit_archive(p).issues, [])

    def test_symlink_entry_detected(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'link.zip'
            info = zipfile.ZipInfo('link'); info.create_system = 3; info.external_attr = (stat.S_IFLNK | 0o777) << 16
            with zipfile.ZipFile(p, 'w') as archive: archive.writestr(info, 'target')
            self.assertEqual(audit_archive(p).issues[0].code, 'symlink_entry')

    def test_non_unix_external_attributes_are_not_read_as_unix_mode(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'dos.zip'
            info = zipfile.ZipInfo('ordinary.txt')
            info.create_system = 0
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            with zipfile.ZipFile(p, 'w') as archive: archive.writestr(info, 'plain file')
            self.assertEqual(audit_archive(p).issues, [])

    def test_invalid_zip(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'bad.zip'; p.write_bytes(b'not a zip')
            self.assertEqual(audit_archive(p).issues[0].code, 'invalid_archive')

    def test_payloads_are_never_opened(self):
        with tempfile.TemporaryDirectory() as td:
            p = Path(td) / 'data.zip'; self.make_zip(p, [('file.txt', 'PRIVATE-PAYLOAD')])
            with patch.object(zipfile.ZipFile, 'open', side_effect=AssertionError('payload opened')):
                report = audit_archive(p)
            self.assertEqual(report.entries, 1)
            self.assertNotIn('PRIVATE-PAYLOAD', json.dumps(report.__dict__, default=lambda x: x.__dict__))

    def test_cli_exit_codes(self):
        with tempfile.TemporaryDirectory() as td:
            good = Path(td) / 'good.zip'; bad = Path(td) / 'bad.zip'; malformed = Path(td) / 'malformed.zip'
            self.make_zip(good, [('ok.txt', 'x')]); self.make_zip(bad, [('../bad.txt', 'secret')]); malformed.write_bytes(b'no archive')
            g = subprocess.run([sys.executable, str(ROOT / 'zip_extraction_path_audit.py'), str(good)], capture_output=True, text=True, errors='replace')
            b = subprocess.run([sys.executable, str(ROOT / 'zip_extraction_path_audit.py'), str(bad)], capture_output=True, text=True, errors='replace')
            broken = subprocess.run([sys.executable, str(ROOT / 'zip_extraction_path_audit.py'), str(malformed)], capture_output=True, text=True, errors='replace')
            self.assertEqual((g.returncode, b.returncode, broken.returncode), (0, 1, 2))
            self.assertNotIn('bad.txt', b.stdout)

if __name__ == '__main__':
    unittest.main()
