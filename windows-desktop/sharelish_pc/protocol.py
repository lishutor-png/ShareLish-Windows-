"""Byte-for-byte compatible implementation of ShareLish v1 framed wire protocol (SLSH)."""

from __future__ import annotations

import enum
import io
import struct
from dataclasses import dataclass, field
from typing import List, Optional, Tuple


MAGIC = 0x534C5348  # "SLSH"
CURRENT_VERSION = 1
HEADER_SIZE_BYTES = 11  # 4 magic + 2 version + 1 type + 4 bodyLength
MAX_ID_BYTES = 128
MAX_PAYLOAD_BYTES = 257 * 1024
MAX_FRAME_BODY_BYTES = MAX_PAYLOAD_BYTES + (MAX_ID_BYTES * 4) + 32

MAX_FILES_PER_TRANSFER = 500
MAX_SINGLE_FILE_BYTES = 10 * 1024 * 1024 * 1024  # 10 GiB
MAX_TOTAL_TRANSFER_BYTES = 50 * 1024 * 1024 * 1024  # 50 GiB
MAX_MANIFEST_ID_LENGTH = 64
MAX_MIME_LENGTH = 128
MAX_RELATIVE_PATH_LENGTH = 180
MAX_MANIFEST_BYTES = 128 * 1024
MAX_FILENAME_LENGTH = 180
MAX_FILENAME_UTF8_BYTES = 240
SHA256_HEX_LENGTH = 64
DEFAULT_CHUNK_SIZE_BYTES = 64 * 1024


class ProtocolError(IOError):
    """Raised on malformed, truncated, or incompatible ShareLish frames."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


class MessageType(enum.IntEnum):
    HELLO = 1
    HELLO_ACK = 2
    SESSION_REQUEST = 3
    SESSION_APPROVE = 4
    SESSION_REJECT = 5
    AUTH_CONFIRM = 6
    AUTH_OK = 7
    AUTH_FAIL = 8
    HEARTBEAT_PING = 9
    HEARTBEAT_PONG = 10
    DISCONNECT = 11
    ERROR = 12
    TRANSFER_MANIFEST = 13
    TRANSFER_APPROVE = 14
    TRANSFER_REJECT = 15
    FILE_START = 16
    FILE_CHUNK = 17
    FILE_END = 18
    FILE_VERIFIED = 19
    FILE_ERROR = 20
    TRANSFER_CANCEL = 21
    CODE_VERIFY_CONFIRM = 22
    CODE_VERIFY_REJECT = 23
    RESUME_MANIFEST = 24
    RESUME_STATUS_RESPONSE = 25
    RESUME_AUTH_PROOF = 26
    RESUME_READY = 27
    FOLDER_MANIFEST = 28
    FOLDER_RESUME_STATUS = 29


@dataclass
class ProtocolFrame:
    type: MessageType
    device_id: str
    session_id: str
    request_id: str
    payload: bytes = b""
    protocol_version: int = CURRENT_VERSION


@dataclass
class TransferFileEntry:
    file_id: str
    file_name: str
    size_bytes: int
    mime_type: str = "application/octet-stream"
    relative_path: str = ""
    expected_sha256: str = ""


@dataclass
class TransferManifest:
    transfer_id: str
    session_id: str
    files: List[TransferFileEntry] = field(default_factory=list)

    @property
    def file_count(self) -> int:
        return len(self.files)

    @property
    def total_bytes(self) -> int:
        return sum(f.size_bytes for f in self.files)


def _read_exact(sock_or_stream, n: int) -> bytes:
    """Read exactly n bytes from a socket or binary file-like object."""
    if n == 0:
        return b""
    buf = bytearray()
    recv = getattr(sock_or_stream, "recv", None)
    while len(buf) < n:
        remaining = n - len(buf)
        chunk = recv(remaining) if recv is not None else sock_or_stream.read(remaining)
        if not chunk:
            raise ProtocolError("UNEXPECTED_EOF", f"Koneksi terputus ({len(buf)}/{n} byte).")
        buf.extend(chunk)
    return bytes(buf)


def _write_all(sock_or_stream, data: bytes) -> None:
    sendall = getattr(sock_or_stream, "sendall", None)
    if sendall is not None:
        sendall(data)
    else:
        sock_or_stream.write(data)
        if hasattr(sock_or_stream, "flush"):
            sock_or_stream.flush()


def _write_bounded_str(out: io.BytesIO, value: str, max_bytes: int) -> None:
    raw = value.encode("utf-8")
    if len(raw) > max_bytes:
        raise ProtocolError("PAYLOAD_TOO_LARGE", f"String melebihi batas {max_bytes} byte.")
    out.write(struct.pack(">I", len(raw)))
    out.write(raw)


def _read_bounded_str(stream: io.BytesIO, max_bytes: int) -> str:
    len_bytes = stream.read(4)
    if len(len_bytes) < 4:
        raise ProtocolError("MALFORMED_PAYLOAD", "Panjang string tidak lengkap.")
    (length,) = struct.unpack(">I", len_bytes)
    if length < 0 or length > max_bytes:
        raise ProtocolError("MALFORMED_PAYLOAD", f"Panjang string di luar batas: {length}")
    raw = stream.read(length)
    if len(raw) < length:
        raise ProtocolError("MALFORMED_PAYLOAD", "Isi string terpotong.")
    return raw.decode("utf-8")


def write_frame(sock_or_stream, frame: ProtocolFrame) -> None:
    if frame.protocol_version != CURRENT_VERSION:
        raise ProtocolError("UNSUPPORTED_VERSION", f"Versi protokol tidak didukung: {frame.protocol_version}")
    if len(frame.payload) > MAX_PAYLOAD_BYTES:
        raise ProtocolError("PAYLOAD_TOO_LARGE", "Payload frame terlalu besar.")

    body = io.BytesIO()
    _write_bounded_str(body, frame.device_id, MAX_ID_BYTES)
    _write_bounded_str(body, frame.session_id, MAX_ID_BYTES)
    _write_bounded_str(body, frame.request_id, MAX_ID_BYTES)
    body.write(struct.pack(">I", len(frame.payload)))
    body.write(frame.payload)
    body_bytes = body.getvalue()

    if len(body_bytes) > MAX_FRAME_BODY_BYTES:
        raise ProtocolError("PAYLOAD_TOO_LARGE", "Body frame melebihi batas maksimum.")

    header = struct.pack(">IHBI", MAGIC, frame.protocol_version, int(frame.type), len(body_bytes))
    _write_all(sock_or_stream, header + body_bytes)


def read_frame(sock_or_stream, max_payload_bytes: int = MAX_PAYLOAD_BYTES) -> ProtocolFrame:
    header = _read_exact(sock_or_stream, HEADER_SIZE_BYTES)
    magic, version, type_code, body_length = struct.unpack(">IHBI", header)

    if magic != MAGIC:
        raise ProtocolError("BAD_MAGIC", "Header protokol ShareLish tidak valid.")
    if version != CURRENT_VERSION:
        raise ProtocolError("UNSUPPORTED_VERSION", f"Versi protokol tidak kompatibel (v{version}).")
    try:
        msg_type = MessageType(type_code)
    except ValueError as exc:
        raise ProtocolError("UNKNOWN_MESSAGE_TYPE", f"Tipe pesan tidak dikenal: {type_code}") from exc

    max_body = max_payload_bytes + (MAX_ID_BYTES * 4) + 32
    if body_length < 0 or body_length > max_body:
        raise ProtocolError("PAYLOAD_TOO_LARGE", f"Panjang body tidak valid: {body_length}")

    body_bytes = _read_exact(sock_or_stream, body_length)
    stream = io.BytesIO(body_bytes)
    device_id = _read_bounded_str(stream, MAX_ID_BYTES)
    session_id = _read_bounded_str(stream, MAX_ID_BYTES)
    request_id = _read_bounded_str(stream, MAX_ID_BYTES)

    len_bytes = stream.read(4)
    if len(len_bytes) < 4:
        raise ProtocolError("MALFORMED_PAYLOAD", "Panjang payload tidak ditemukan.")
    (payload_length,) = struct.unpack(">I", len_bytes)
    if payload_length < 0 or payload_length > max_payload_bytes:
        raise ProtocolError("PAYLOAD_TOO_LARGE", f"Panjang payload tidak valid: {payload_length}")

    payload = stream.read(payload_length)
    if len(payload) < payload_length:
        raise ProtocolError("MALFORMED_PAYLOAD", "Payload terpotong.")
    if stream.tell() != len(body_bytes):
        raise ProtocolError("MALFORMED_PAYLOAD", "Ada byte tambahan yang tidak terduga di frame.")

    return ProtocolFrame(
        protocol_version=version,
        type=msg_type,
        device_id=device_id,
        session_id=session_id,
        request_id=request_id,
        payload=payload,
    )


def encode_fields(*fields: str) -> bytes:
    buf = io.BytesIO()
    buf.write(struct.pack(">I", len(fields)))
    for field_val in fields:
        _write_bounded_str(buf, field_val, 4096)
    return buf.getvalue()


def decode_fields(payload: bytes, expected_count: Optional[int] = None) -> List[str]:
    stream = io.BytesIO(payload)
    count_bytes = stream.read(4)
    if len(count_bytes) < 4:
        raise ProtocolError("MALFORMED_PAYLOAD", "Jumlah field tidak ditemukan.")
    (count,) = struct.unpack(">I", count_bytes)
    if count < 0 or count > 32:
        raise ProtocolError("MALFORMED_PAYLOAD", f"Jumlah field tidak valid: {count}")
    if expected_count is not None and count != expected_count:
        raise ProtocolError("MALFORMED_PAYLOAD", f"Diharapkan {expected_count} field, diterima {count}.")
    return [_read_bounded_str(stream, 4096) for _ in range(count)]


def encode_file_chunk_payload(file_id: str, chunk_index: int, data: bytes) -> bytes:
    id_bytes = file_id.encode("utf-8")
    return struct.pack(">I", len(id_bytes)) + id_bytes + struct.pack(">QI", chunk_index, len(data)) + data


def decode_file_chunk_payload(payload: bytes) -> Tuple[str, int, bytes]:
    if len(payload) < 16:
        raise ProtocolError("MALFORMED_PAYLOAD", "Payload chunk terlalu pendek.")
    (id_len,) = struct.unpack(">I", payload[:4])
    if id_len < 0 or id_len > MAX_MANIFEST_ID_LENGTH * 2 or 4 + id_len + 12 > len(payload):
        raise ProtocolError("MALFORMED_PAYLOAD", "Panjang fileId pada chunk tidak valid.")
    file_id = payload[4 : 4 + id_len].decode("utf-8")
    offset = 4 + id_len
    chunk_index, data_len = struct.unpack(">QI", payload[offset : offset + 12])
    offset += 12
    if data_len < 0 or data_len > 256 * 1024 or offset + data_len != len(payload):
        raise ProtocolError("MALFORMED_PAYLOAD", "Ukuran data chunk tidak valid.")
    return file_id, chunk_index, payload[offset : offset + data_len]


def is_valid_sha256_hex(value: str) -> bool:
    if len(value) != SHA256_HEX_LENGTH:
        return False
    return all(ch in "0123456789abcdefABCDEF" for ch in value)


def contains_path_traversal(raw_name: str) -> bool:
    if ".." in raw_name or "/" in raw_name or "\\" in raw_name or "\x00" in raw_name:
        return True
    if len(raw_name) >= 2 and raw_name[0].isalpha() and raw_name[1] == ":":
        return True
    return False


def validate_safe_file_name(raw_name: str) -> str:
    trimmed = raw_name.strip()
    if not trimmed:
        raise ProtocolError("MALFORMED_PAYLOAD", "Nama file tidak boleh kosong.")
    if contains_path_traversal(trimmed) or trimmed in (".", ".."):
        raise ProtocolError("PATH_TRAVERSAL_BLOCKED", f"Nama file tidak aman: {raw_name}")
    if any(ord(c) < 0x20 or ord(c) == 0x7F for c in trimmed):
        raise ProtocolError("MALFORMED_PAYLOAD", "Nama file mengandung karakter kontrol.")
    if len(trimmed) > MAX_FILENAME_LENGTH or len(trimmed.encode("utf-8")) > MAX_FILENAME_UTF8_BYTES:
        raise ProtocolError("MALFORMED_PAYLOAD", "Nama file terlalu panjang.")
    return trimmed


def encode_manifest(manifest: TransferManifest) -> bytes:
    if not manifest.files:
        raise ProtocolError("MALFORMED_PAYLOAD", "Daftar file tidak boleh kosong.")
    if len(manifest.files) > MAX_FILES_PER_TRANSFER:
        raise ProtocolError("MALFORMED_PAYLOAD", "Jumlah file melebihi batas maksimum.")

    buf = io.BytesIO()
    _write_bounded_str(buf, manifest.transfer_id, MAX_MANIFEST_ID_LENGTH * 2)
    _write_bounded_str(buf, manifest.session_id, MAX_MANIFEST_ID_LENGTH * 2)
    buf.write(struct.pack(">I", len(manifest.files)))

    seen = set()
    total = 0
    for entry in manifest.files:
        if not entry.file_id or entry.file_id in seen:
            raise ProtocolError("MALFORMED_PAYLOAD", "File ID tidak valid atau duplikat.")
        seen.add(entry.file_id)
        validate_safe_file_name(entry.file_name)
        if entry.size_bytes < 0 or entry.size_bytes > MAX_SINGLE_FILE_BYTES:
            raise ProtocolError("MALFORMED_PAYLOAD", f"Ukuran file tidak valid: {entry.file_name}")
        total += entry.size_bytes
        if total > MAX_TOTAL_TRANSFER_BYTES:
            raise ProtocolError("MALFORMED_PAYLOAD", "Total ukuran transfer melebihi batas.")
        if entry.expected_sha256 and not is_valid_sha256_hex(entry.expected_sha256):
            raise ProtocolError("MALFORMED_PAYLOAD", "Format SHA-256 tidak valid.")

        _write_bounded_str(buf, entry.file_id, MAX_MANIFEST_ID_LENGTH * 2)
        _write_bounded_str(buf, entry.file_name, MAX_FILENAME_UTF8_BYTES)
        buf.write(struct.pack(">Q", entry.size_bytes))
        _write_bounded_str(buf, entry.mime_type, MAX_MIME_LENGTH * 2)
        _write_bounded_str(buf, entry.relative_path, MAX_RELATIVE_PATH_LENGTH * 2)
        _write_bounded_str(buf, entry.expected_sha256, SHA256_HEX_LENGTH)

    data = buf.getvalue()
    if len(data) > MAX_MANIFEST_BYTES or len(data) > MAX_PAYLOAD_BYTES:
        raise ProtocolError("PAYLOAD_TOO_LARGE", "Ukuran manifest melebihi batas.")
    return data


def decode_manifest(payload: bytes) -> TransferManifest:
    if len(payload) > MAX_MANIFEST_BYTES:
        raise ProtocolError("PAYLOAD_TOO_LARGE", "Ukuran manifest melebihi batas.")
    stream = io.BytesIO(payload)
    transfer_id = _read_bounded_str(stream, MAX_MANIFEST_ID_LENGTH * 2)
    session_id = _read_bounded_str(stream, MAX_MANIFEST_ID_LENGTH * 2)
    count_bytes = stream.read(4)
    if len(count_bytes) < 4:
        raise ProtocolError("MALFORMED_PAYLOAD", "Manifest terpotong.")
    (count,) = struct.unpack(">I", count_bytes)
    if count <= 0 or count > MAX_FILES_PER_TRANSFER:
        raise ProtocolError("MALFORMED_PAYLOAD", f"Jumlah file manifest tidak valid: {count}")

    files: List[TransferFileEntry] = []
    seen = set()
    total = 0
    for _ in range(count):
        file_id = _read_bounded_str(stream, MAX_MANIFEST_ID_LENGTH * 2)
        file_name = validate_safe_file_name(_read_bounded_str(stream, MAX_FILENAME_UTF8_BYTES))
        size_bytes_raw = stream.read(8)
        if len(size_bytes_raw) < 8:
            raise ProtocolError("MALFORMED_PAYLOAD", "Ukuran file manifest terpotong.")
        (size_bytes,) = struct.unpack(">Q", size_bytes_raw)
        mime_type = _read_bounded_str(stream, MAX_MIME_LENGTH * 2)
        relative_path = _read_bounded_str(stream, MAX_RELATIVE_PATH_LENGTH * 2)
        expected_sha256 = _read_bounded_str(stream, SHA256_HEX_LENGTH)

        if not file_id or file_id in seen:
            raise ProtocolError("MALFORMED_PAYLOAD", "File ID duplikat atau kosong.")
        seen.add(file_id)
        if size_bytes > MAX_SINGLE_FILE_BYTES:
            raise ProtocolError("MALFORMED_PAYLOAD", "Ukuran file melebihi batas kebijakan.")
        total += size_bytes
        if total > MAX_TOTAL_TRANSFER_BYTES:
            raise ProtocolError("MALFORMED_PAYLOAD", "Total ukuran transfer melebihi batas.")
        if relative_path and contains_path_traversal(relative_path):
            raise ProtocolError("PATH_TRAVERSAL_BLOCKED", "Relative path tidak aman.")
        if expected_sha256 and not is_valid_sha256_hex(expected_sha256):
            raise ProtocolError("MALFORMED_PAYLOAD", "Checksum SHA-256 manifest tidak valid.")

        files.append(
            TransferFileEntry(
                file_id=file_id,
                file_name=file_name,
                size_bytes=size_bytes,
                mime_type=mime_type,
                relative_path=relative_path,
                expected_sha256=expected_sha256,
            )
        )

    if stream.tell() != len(payload):
        raise ProtocolError("MALFORMED_PAYLOAD", "Byte tambahan tidak terduga pada manifest.")

    return TransferManifest(transfer_id=transfer_id, session_id=session_id, files=files)
