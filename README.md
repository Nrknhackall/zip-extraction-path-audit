# ZIP Extraction Path Audit

Inspect ZIP central-directory member names for parent traversal, absolute paths, embedded NUL bytes, Windows alternate data streams, reserved Windows device names, case/trailing-dot collisions, file/directory target conflicts, and Unix symlink entries. It does not extract files or read member payloads. Python 3.11+; standard library only.

## Usage

```powershell
python zip_extraction_path_audit.py .\download.zip
python -m unittest discover -s tests -v
```

The path checks normalize `/` and `\\` separators and compare destination names case-insensitively with trailing spaces/dots removed. Findings report entry numbers and issue codes, not member names. This is a path-safety check only; it does not verify archive signatures, compression ratios, CRCs, or every platform-specific extraction rule.

Exit codes: `0` no findings, `1` findings, `2` invalid archive or input error.

## License

MIT. See [LICENSE](LICENSE).
