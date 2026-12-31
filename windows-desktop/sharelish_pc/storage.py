"""Safe filename sanitization, duplicate handling, and atomic staging for ShareLish Windows."""

from __future__ import annotations

import os
import re
import shutil
import unicodedata
from pathlib import Path
from typing import Callable


MAX_FILENAME_LENGTH = 180
MAX_FILENAME_UTF8_BYTES = 240
FALLBACK_NAME = "file_diterima"

_CONTROL_CHARS = re.compile(r"[\x00-\x1f\x7f]")
_INVALID_FS_CHARS = re.compile(r'[<>:"/\\|?*]')
_WINDOWS_RESERVED = re.compile(r"^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$", re.IGNORECASE)


def get_default_download_dir() -> Path:
    downloads = Path.home() / "Downloads" / "ShareLish"
    downloads.mkdir(parents=True, exist_ok=True)
    return downloads


def format_bytes(num_bytes: int) -> str:
    if num_bytes < 1024:
        return f"{num_bytes} B"
    val = float(num_bytes)
    for unit in ("KB", "MB", "GB", "TB"):
        val /= 1024.0
        if val < 1024.0 or unit == "TB":
            return f"{val:.2f} {unit}" if unit in ("GB", "TB") else f"{val:.1f} {unit}"
    return f"{num_bytes} B"


def _truncate_preserving_ext(name: str, max_chars: int, max_utf8: int) -> str:
    if len(name) <= max_chars and len(name.encode("utf-8")) <= max_utf8:
        return name
    dot_idx = name.rfind(".")
    if 0 < dot_idx and len(name) - dot_idx <= 16:
        stem, ext = name[:dot_idx], name[dot_idx:]
    else:
        stem, ext = name, ""

    max_stem = max(1, max_chars - len(ext))
    out_chars = []
    cur_bytes = len(ext.encode("utf-8"))
    for ch in stem[:max_stem]:
        b = len(ch.encode("utf-8"))
        if cur_bytes + b > max_utf8:
            break
        out_chars.append(ch)
        cur_bytes += b
    result = "".join(out_chars).rstrip(". ") + ext
    return result or FALLBACK_NAME


def sanitize_filename(raw_name: str) -> str:
    normalized = unicodedata.normalize("NFC", raw_name)
    no_ctrl = _CONTROL_CHARS.sub("", normalized)
    base = no_ctrl.replace("\\", "/").rsplit("/", 1)[-1]
    cleaned = _INVALID_FS_CHARS.sub("_", base).replace("..", "_").strip().rstrip(". ")
    if not cleaned or cleaned in (".", ".."):
        return FALLBACK_NAME
    if _WINDOWS_RESERVED.match(cleaned):
        cleaned = f"_{cleaned}"
    return _truncate_preserving_ext(cleaned, MAX_FILENAME_LENGTH, MAX_FILENAME_UTF8_BYTES)


def next_duplicate_name(base_safe_name: str, exists: Callable[[str], bool]) -> str:
    if not exists(base_safe_name):
        return base_safe_name
    dot_idx = base_safe_name.rfind(".")
    if dot_idx > 0:
        stem, ext = base_safe_name[:dot_idx], base_safe_name[dot_idx:]
    else:
        stem, ext = base_safe_name, ""
    for counter in range(1, 10_001):
        suffix = f" ({counter})"
        limit = max(1, MAX_FILENAME_LENGTH - len(suffix) - len(ext))
        candidate = f"{stem[:limit].rstrip()}{suffix}{ext}"
        candidate = _truncate_preserving_ext(candidate, MAX_FILENAME_LENGTH, MAX_FILENAME_UTF8_BYTES)
        if not exists(candidate):
            return candidate
    raise RuntimeError("Tidak dapat membuat nama file unik untuk menghindari duplikat.")


def get_free_space_bytes(folder: Path) -> int:
    folder.mkdir(parents=True, exist_ok=True)
    return shutil.disk_usage(folder).free


def ensure_contained_path(base_dir: Path, filename: str) -> Path:
    resolved_base = base_dir.resolve()
    candidate = (resolved_base / filename).resolve()
    try:
        candidate.relative_to(resolved_base)
    except ValueError as exc:
        raise PermissionError("Percobaan path traversal diblokir.") from exc
    return candidate


def cleanup_orphan_part_files(folder: Path) -> int:
    if not folder.exists():
        return 0
    removed = 0
    for item in folder.glob(".sharelish_tmp_*.part"):
        try:
            if item.is_file():
                item.unlink()
                removed += 1
        except OSError:
            pass
    return removed


class StagedFileWriter:
    """Atomic .part staging writer that commits ONLY after exact size + SHA-256 verification."""

    def __init__(
        self,
        dest_dir: Path,
        transfer_id: str,
        file_id: str,
        raw_file_name: str,
        duplicate_policy: str = "AUTO_RENAME",
    ):
        self.dest_dir = dest_dir
        self.dest_dir.mkdir(parents=True, exist_ok=True)
        self.safe_name = sanitize_filename(raw_file_name)
        self.duplicate_policy = duplicate_policy
        self.final_name = self.safe_name
        self.final_path = ensure_contained_path(self.dest_dir, self.final_name)
        self.skipped = False
        if duplicate_policy == "SKIP" and self.final_path.exists():
            self.skipped = True
        elif duplicate_policy == "AUTO_RENAME":
            self.final_name = next_duplicate_name(
                self.safe_name, lambda name: ensure_contained_path(self.dest_dir, name).exists()
            )
            self.final_path = ensure_contained_path(self.dest_dir, self.final_name)

        safe_tid = re.sub(r"[^a-zA-Z0-9_-]", "", transfer_id)[:16] or "tx"
        safe_fid = re.sub(r"[^a-zA-Z0-9_-]", "", file_id)[:16] or "f"
        self.temp_path = ensure_contained_path(self.dest_dir, f".sharelish_tmp_{safe_tid}_{safe_fid}.part")
        self._fp = None
        if not self.skipped:
            self._fp = open(self.temp_path, "wb")

    def write(self, data: bytes) -> None:
        if self._fp is not None:
            self._fp.write(data)

    def commit(self) -> tuple[str, bool]:
        """Flush, fsync, and atomically move temp file into place. Returns (saved_name, skipped)."""
        if self.skipped:
            return self.final_name, True
        if self._fp is not None:
            self._fp.flush()
            os.fsync(self._fp.fileno())
            self._fp.close()
            self._fp = None

        target = self.final_path
        if self.duplicate_policy == "OVERWRITE_EXPLICIT" and target.exists():
            bak_path = target.with_name(f".sharelish_bak_{target.name}")
            os.replace(target, bak_path)
            try:
                os.replace(self.temp_path, target)
            except Exception:
                os.replace(bak_path, target)
                raise
            try:
                bak_path.unlink()
            except OSError:
                pass
        else:
            os.replace(self.temp_path, target)
        return self.final_name, False

    def abort(self) -> None:
        if self._fp is not None:
            try:
                self._fp.close()
            except Exception:
                pass
            self._fp = None
        if self.temp_path.exists():
            try:
                self.temp_path.unlink()
            except OSError:
                pass
