"""Audit ZIP central-directory paths without extracting or reading payloads."""
from __future__ import annotations
import argparse
import json
import re
import stat
import sys
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path

DRIVE_RE = re.compile(r'^[A-Za-z]:')
RESERVED_DEVICE_RE = re.compile(r'^(?:con|prn|aux|nul|com[1-9¹²³]|lpt[1-9¹²³])(?:\..*)?$', re.IGNORECASE)

@dataclass
class Issue:
    entry: int
    code: str

@dataclass
class Report:
    archive: str
    entries: int
    issues: list[Issue]

def _normalized_target(name: str) -> str:
    normalized = name.replace('\\', '/').strip('/')
    return '/'.join(part.rstrip(' .').casefold() for part in normalized.split('/') if part not in {'', '.'})

def _classify(name: str) -> list[str]:
    result = []
    normalized = name.replace('\\', '/')
    if '\x00' in name:
        result.append('nul_byte_in_path')
    if normalized.startswith('/') or DRIVE_RE.match(name) or DRIVE_RE.match(normalized):
        result.append('absolute_path')
    drive_prefix_length = 2 if DRIVE_RE.match(normalized) else 0
    if ':' in normalized[drive_prefix_length:]:
        result.append('windows_alternate_data_stream')
    if any(part == '..' for part in normalized.split('/')):
        result.append('path_traversal')
    if any(RESERVED_DEVICE_RE.fullmatch(part.rstrip(' .')) for part in normalized.split('/') if part not in {'', '.'}):
        result.append('windows_reserved_device_name')
    return result

def audit_archive(path: Path) -> Report:
    issues: list[Issue] = []
    try:
        with zipfile.ZipFile(path, 'r') as archive:
            infos = archive.infolist()
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile):
        return Report(path.name, 0, [Issue(0, 'invalid_archive')])
    seen: dict[str, int] = {}
    seen_files: set[str] = set()
    seen_descendants: set[str] = set()
    for index, info in enumerate(infos, 1):
        # ZipInfo.filename is truncated at NUL; inspect the central directory
        # name retained in orig_filename so hidden path components are checked.
        raw_name = info.orig_filename
        for code in _classify(raw_name):
            issues.append(Issue(index, code))
        mode = info.external_attr >> 16
        # The upper external-attribute bits are Unix mode bits only for
        # archives created on Unix. Other hosts define that field differently.
        if info.create_system == 3 and stat.S_ISLNK(mode):
            issues.append(Issue(index, 'symlink_entry'))
        target = _normalized_target(info.filename)
        if target in seen:
            issues.append(Issue(index, 'duplicate_windows_target'))
        else:
            seen[target] = index
        is_directory = (
            info.filename.replace('\\', '/').endswith('/')
            or stat.S_ISDIR(mode)
            or bool(info.external_attr & 0x10)
        )
        parts = target.split('/') if target else []
        ancestors = ['/'.join(parts[:depth]) for depth in range(1, len(parts))]
        if any(parent in seen_files for parent in ancestors) or (
            not is_directory and target in seen_descendants
        ):
            issues.append(Issue(index, 'file_directory_conflict'))
        seen_descendants.update(ancestors)
        if target and not is_directory:
            seen_files.add(target)
    return Report(path.name, len(infos), issues)

def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description='Check ZIP member extraction paths without extracting archive contents.')
    parser.add_argument('archive', type=Path)
    args = parser.parse_args(argv)
    report = audit_archive(args.archive)
    print(json.dumps(asdict(report), ensure_ascii=False, indent=2))
    if any(issue.code == 'invalid_archive' for issue in report.issues):
        return 2
    return 1 if report.issues else 0

if __name__ == '__main__':
    raise SystemExit(main())
