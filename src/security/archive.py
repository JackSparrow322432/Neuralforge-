"""Safe extraction of uploaded archives.

An auditor that accepts ZIP uploads is itself an attack surface. This module
defends against the classic archive attacks:
- Zip Slip (CWE-22): members named ``../../etc/cron.d/x`` or absolute paths;
- symlink members pointing outside the extraction folder;
- zip bombs: limits on member count, total uncompressed size and ratio.
"""

from __future__ import annotations

import stat
import zipfile
from pathlib import Path, PurePosixPath

MAX_MEMBERS = 20_000
MAX_TOTAL_BYTES = 300 * 1024 * 1024
MAX_RATIO = 200  # uncompressed / compressed


class UnsafeArchiveError(ValueError):
    pass


def safe_extract_zip(archive: Path, dest: Path) -> int:
    dest = dest.resolve()
    dest.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive) as zf:
        members = zf.infolist()
        if len(members) > MAX_MEMBERS:
            raise UnsafeArchiveError(
                f"too many files in archive ({len(members)} > {MAX_MEMBERS})"
            )
        total = sum(m.file_size for m in members)
        compressed = sum(m.compress_size for m in members) or 1
        if total > MAX_TOTAL_BYTES or total / compressed > MAX_RATIO:
            raise UnsafeArchiveError("archive expands too much (possible zip bomb)")

        count = 0
        for m in members:
            name = m.filename.replace("\\", "/")
            pure = PurePosixPath(name)
            if pure.is_absolute() or ".." in pure.parts or (name[1:2] == ":"):
                raise UnsafeArchiveError(f"unsafe path in archive: {m.filename!r}")
            if stat.S_ISLNK(m.external_attr >> 16):
                raise UnsafeArchiveError(f"symlink in archive: {m.filename!r}")
            target = (dest / pure).resolve()
            if target != dest and dest not in target.parents:
                raise UnsafeArchiveError(f"unsafe path in archive: {m.filename!r}")
            if m.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            with zf.open(m) as src, open(target, "wb") as out:
                written = 0
                while chunk := src.read(1 << 16):
                    written += len(chunk)
                    if written > m.file_size + 1024:  # header lied about the size
                        raise UnsafeArchiveError("member larger than declared")
                    out.write(chunk)
            count += 1
    return count
