"""ShareLish Windows mTLS TCP Server & Client Transfer Engine."""

from __future__ import annotations

import hashlib
import mimetypes
import select
import socket
import threading
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, List, Optional, Tuple

from OpenSSL import SSL

from .protocol import (
    CURRENT_VERSION,
    DEFAULT_CHUNK_SIZE_BYTES,
    MessageType,
    ProtocolError,
    ProtocolFrame,
    TransferFileEntry,
    TransferManifest,
    decode_fields,
    decode_file_chunk_payload,
    decode_manifest,
    encode_fields,
    encode_file_chunk_payload,
    encode_manifest,
    read_frame,
    write_frame,
)
from .security import (
    DeviceIdentity,
    TrustedPeerStore,
    compute_tls_bound_auth_proof,
    derive_six_digit_sas_code,
    format_short_fingerprint,
    generate_nonce,
    generate_session_token,
    verify_tls_bound_auth_proof,
    wrap_mutual_tls,
)
from .storage import (
    StagedFileWriter,
    cleanup_orphan_part_files,
    get_free_space_bytes,
    sanitize_filename,
)


MIN_FREE_SPACE_HEADROOM_BYTES = 10 * 1024 * 1024  # 10 MiB


class TlsSocketAdapter:
    """Wraps a pyOpenSSL SSL.Connection to provide reliable blocking recv/sendall with timeout."""

    def __init__(self, ssl_conn: SSL.Connection, timeout_sec: float = 30.0):
        self._ssl = ssl_conn
        self._timeout = timeout_sec

    def settimeout(self, timeout_sec: Optional[float]) -> None:
        self._timeout = timeout_sec

    def recv(self, size: int) -> bytes:
        deadline = (time.monotonic() + self._timeout) if self._timeout else None
        while True:
            try:
                return self._ssl.recv(size)
            except SSL.ZeroReturnError:
                return b""
            except SSL.WantReadError:
                self._wait(read=True, deadline=deadline)
            except SSL.WantWriteError:
                self._wait(read=False, deadline=deadline)

    def sendall(self, data: bytes) -> None:
        deadline = (time.monotonic() + self._timeout) if self._timeout else None
        view = memoryview(data)
        sent = 0
        while sent < len(data):
            try:
                n = self._ssl.send(view[sent:])
                if n <= 0:
                    raise OSError("Koneksi TLS tertutup saat mengirim data.")
                sent += n
            except SSL.WantReadError:
                self._wait(read=True, deadline=deadline)
            except SSL.WantWriteError:
                self._wait(read=False, deadline=deadline)

    def _wait(self, read: bool, deadline: Optional[float]) -> None:
        remaining = None
        if deadline is not None:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise socket.timeout("Waktu tunggu koneksi TLS habis.")
        rlist = [self._ssl] if read else []
        wlist = [] if read else [self._ssl]
        ready_r, ready_w, _ = select.select(rlist, wlist, [], remaining)
        if not ready_r and not ready_w:
            raise socket.timeout("Waktu tunggu koneksi TLS habis.")

    def close(self) -> None:
        try:
            self._ssl.shutdown()
        except Exception:
            pass
        try:
            self._ssl.close()
        except Exception:
            pass


@dataclass
class TransferProgressEvent:
    direction: str  # "SEND" or "RECEIVE"
    peer_name: str
    file_name: str
    file_index: int
    total_files: int
    bytes_transferred: int
    total_bytes: int
    speed_mb_s: float
    status_text: str


@dataclass
class SessionCallbacks:
    """Thread-safe UI callbacks invoked from background network threads."""

    on_status: Callable[[str], None]
    on_progress: Callable[[Optional[TransferProgressEvent]], None]
    on_history_add: Callable[[str, str, str, int, str], None]  # direction, peer, summary, bytes, status
    ask_incoming_connection: Callable[[str, str, Optional[str], bool, Optional[str]], bool]
    # args: peer_name, peer_fp_short, sas_code_or_none, is_fp_changed, old_fp_short -> approved
    ask_outgoing_sas_match: Callable[[str, str, str, bool, Optional[str]], bool]
    # args: peer_name, peer_fp_short, sas_code, is_fp_changed, old_fp_short -> matched
    ask_incoming_files: Callable[[str, TransferManifest], Tuple[bool, str]]
    # args: peer_name, manifest -> (approved, duplicate_policy)


class ShareLishEngine:
    """Runs the local mutual-TLS TCP server and handles sending/receiving files."""

    def __init__(
        self,
        identity: DeviceIdentity,
        trust_store: TrustedPeerStore,
        download_dir: Path,
        callbacks: SessionCallbacks,
    ):
        self.identity = identity
        self.trust_store = trust_store
        self.download_dir = download_dir
        self.callbacks = callbacks
        self._server_sock: Optional[socket.socket] = None
        self._accept_thread: Optional[threading.Thread] = None
        self._running = False
        self._cancel_event = threading.Event()
        self._active_lock = threading.Lock()
        self._active_adapter: Optional[TlsSocketAdapter] = None
        self.bound_port: int = 0

    def start_server(self, port: int = 0) -> int:
        self.stop_server()
        cleanup_orphan_part_files(self.download_dir)

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", port))
        srv.listen(8)
        self._server_sock = srv
        self.bound_port = srv.getsockname()[1]
        self._running = True

        self._accept_thread = threading.Thread(target=self._accept_loop, args=(srv,), daemon=True)
        self._accept_thread.start()
        return self.bound_port

    def stop_server(self) -> None:
        self._running = False
        self.cancel_active_transfer()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None
        self.bound_port = 0

    def cancel_active_transfer(self) -> None:
        self._cancel_event.set()
        with self._active_lock:
            adapter = self._active_adapter
        if adapter is not None:
            adapter.close()

    def _set_active_adapter(self, adapter: Optional[TlsSocketAdapter]) -> None:
        with self._active_lock:
            self._active_adapter = adapter

    def _accept_loop(self, srv: socket.socket) -> None:
        while self._running:
            try:
                client_sock, _addr = srv.accept()
            except OSError:
                break
            threading.Thread(target=self._handle_incoming, args=(client_sock,), daemon=True).start()

    def _handle_incoming(self, raw_sock: socket.socket) -> None:
        adapter: Optional[TlsSocketAdapter] = None
        self._cancel_event.clear()
        try:
            _tune_socket(raw_sock)
            self.callbacks.on_status("Koneksi masuk diterima, mengamankan TLS...")
            ssl_conn, tls_info = wrap_mutual_tls(raw_sock, self.identity, is_server=True, timeout_sec=15.0)
            adapter = TlsSocketAdapter(ssl_conn, timeout_sec=15.0)
            self._set_active_adapter(adapter)

            hello = read_frame(adapter)
            if hello.type != MessageType.HELLO:
                self._send_error(adapter, "INVALID_HANDSHAKE", "Diharapkan pesan HELLO.")
                return

            server_nonce = generate_nonce()
            write_frame(
                adapter,
                ProtocolFrame(
                    type=MessageType.HELLO_ACK,
                    device_id=self.identity.device_id,
                    session_id="",
                    request_id=hello.request_id,
                    payload=encode_fields(
                        self.identity.display_name,
                        str(CURRENT_VERSION),
                        server_nonce,
                        tls_info.local_fingerprint_sha256,
                    ),
                ),
            )

            req = read_frame(adapter)
            if req.type != MessageType.SESSION_REQUEST:
                self._send_error(adapter, "INVALID_HANDSHAKE", "Diharapkan SESSION_REQUEST.")
                return

            sender_name, client_nonce = decode_fields(req.payload, expected_count=2)
            sender_name = sender_name.strip() or "Perangkat ShareLish"
            sender_id = req.device_id
            session_id = req.session_id
            request_id = req.request_id

            trust_status = self.trust_store.check_trust(sender_id, tls_info.peer_fingerprint_sha256)
            requires_code = trust_status != "TRUSTED"
            is_fp_changed = trust_status == "FINGERPRINT_CHANGED"
            old_rec = self.trust_store.get_record(sender_id) if is_fp_changed else None
            old_fp_short = format_short_fingerprint(old_rec["fingerprint_sha256"]) if old_rec else None
            peer_fp_short = format_short_fingerprint(tls_info.peer_fingerprint_sha256)

            sas_code = None
            if requires_code:
                sas_code = derive_six_digit_sas_code(
                    sender_device_id=sender_id,
                    receiver_device_id=self.identity.device_id,
                    sender_cert_fp_sha256=tls_info.peer_fingerprint_sha256,
                    receiver_cert_fp_sha256=tls_info.local_fingerprint_sha256,
                    tls_protocol=tls_info.protocol,
                    tls_cipher_suite=tls_info.cipher_suite,
                    client_nonce=client_nonce,
                    server_nonce=server_nonce,
                )

            approved = self.callbacks.ask_incoming_connection(
                sender_name, peer_fp_short, sas_code, is_fp_changed, old_fp_short
            )
            if not approved:
                write_frame(
                    adapter,
                    ProtocolFrame(
                        type=MessageType.SESSION_REJECT,
                        device_id=self.identity.device_id,
                        session_id=session_id,
                        request_id=request_id,
                        payload=encode_fields("Permintaan koneksi ditolak di komputer."),
                    ),
                )
                self.callbacks.on_status(f"Koneksi dari {sender_name} ditolak.")
                return

            session_token = generate_session_token()
            write_frame(
                adapter,
                ProtocolFrame(
                    type=MessageType.SESSION_APPROVE,
                    device_id=self.identity.device_id,
                    session_id=session_id,
                    request_id=request_id,
                    payload=encode_fields(session_token, server_nonce),
                ),
            )

            adapter.settimeout(45.0)
            if requires_code:
                code_frame = read_frame(adapter)
                if code_frame.type != MessageType.CODE_VERIFY_CONFIRM:
                    self.callbacks.on_status(f"Verifikasi kode keamanan ditolak oleh {sender_name}.")
                    return

            auth_frame = read_frame(adapter)
            if (
                auth_frame.type != MessageType.AUTH_CONFIRM
                or auth_frame.session_id != session_id
                or auth_frame.request_id != request_id
                or auth_frame.device_id != sender_id
            ):
                self._send_error(adapter, "AUTH_FAIL", "Frame autentikasi tidak valid.")
                return

            (provided_proof,) = decode_fields(auth_frame.payload, expected_count=1)
            ok = verify_tls_bound_auth_proof(
                expected_token=session_token,
                session_id=session_id,
                request_id=request_id,
                client_nonce=client_nonce,
                server_nonce=server_nonce,
                sender_cert_fp_sha256=tls_info.peer_fingerprint_sha256,
                receiver_cert_fp_sha256=tls_info.local_fingerprint_sha256,
                tls_protocol=tls_info.protocol,
                provided_proof=provided_proof,
            )
            if not ok:
                write_frame(
                    adapter,
                    ProtocolFrame(
                        type=MessageType.AUTH_FAIL,
                        device_id=self.identity.device_id,
                        session_id=session_id,
                        request_id=request_id,
                        payload=encode_fields("Bukti HMAC-SHA256 tidak cocok."),
                    ),
                )
                self.callbacks.on_status(f"Autentikasi dari {sender_name} gagal.")
                return

            if requires_code:
                self.trust_store.save_trusted(sender_id, sender_name, tls_info.peer_fingerprint_sha256)
            else:
                self.trust_store.update_last_connected(sender_id, sender_name)

            write_frame(
                adapter,
                ProtocolFrame(
                    type=MessageType.AUTH_OK,
                    device_id=self.identity.device_id,
                    session_id=session_id,
                    request_id=request_id,
                ),
            )
            self.callbacks.on_status(f"Terhubung aman ({tls_info.protocol}) dengan {sender_name}. Menunggu file...")

            # Receive one or more transfer manifests on the authenticated channel
            adapter.settimeout(None)
            while True:
                try:
                    frame = read_frame(adapter)
                except ProtocolError:
                    break
                if frame.type == MessageType.TRANSFER_MANIFEST:
                    self._receive_transfer_manifest(adapter, frame, session_id, sender_name)
                elif frame.type == MessageType.HEARTBEAT_PING:
                    write_frame(
                        adapter,
                        ProtocolFrame(
                            type=MessageType.HEARTBEAT_PONG,
                            device_id=self.identity.device_id,
                            session_id=session_id,
                            request_id=frame.request_id,
                        ),
                    )
                elif frame.type == MessageType.DISCONNECT:
                    break
            self.callbacks.on_status("Siap menerima file dari HP Android.")
        except Exception as exc:
            self.callbacks.on_status(f"Koneksi berakhir: {exc}")
        finally:
            self.callbacks.on_progress(None)
            self._set_active_adapter(None)
            if adapter is not None:
                adapter.close()
            else:
                try:
                    raw_sock.close()
                except OSError:
                    pass

    def _receive_transfer_manifest(
        self,
        adapter: TlsSocketAdapter,
        manifest_frame: ProtocolFrame,
        session_id: str,
        sender_name: str,
    ) -> None:
        manifest = decode_manifest(manifest_frame.payload)
        free_bytes = get_free_space_bytes(self.download_dir)
        if free_bytes < manifest.total_bytes + MIN_FREE_SPACE_HEADROOM_BYTES:
            write_frame(
                adapter,
                ProtocolFrame(
                    type=MessageType.TRANSFER_REJECT,
                    device_id=self.identity.device_id,
                    session_id=session_id,
                    request_id=manifest.transfer_id,
                    payload=encode_fields("Kapasitas penyimpanan komputer tidak mencukupi."),
                ),
            )
            self.callbacks.on_status("Transfer ditolak: ruang penyimpanan komputer tidak cukup.")
            return

        approved, dup_policy = self.callbacks.ask_incoming_files(sender_name, manifest)
        if not approved:
            write_frame(
                adapter,
                ProtocolFrame(
                    type=MessageType.TRANSFER_REJECT,
                    device_id=self.identity.device_id,
                    session_id=session_id,
                    request_id=manifest.transfer_id,
                    payload=encode_fields("Daftar file ditolak pengguna komputer."),
                ),
            )
            self.callbacks.on_status(f"Daftar file dari {sender_name} ditolak.")
            return

        write_frame(
            adapter,
            ProtocolFrame(
                type=MessageType.TRANSFER_APPROVE,
                device_id=self.identity.device_id,
                session_id=session_id,
                request_id=manifest.transfer_id,
                payload=encode_fields(dup_policy),
            ),
        )

        total_received_all = 0
        start_time = time.monotonic()
        last_emit = 0.0
        completed_names: List[str] = []

        for idx, entry in enumerate(manifest.files):
            start_frame = read_frame(adapter)
            if start_frame.type == MessageType.TRANSFER_CANCEL:
                self.callbacks.on_status(f"Transfer dibatalkan oleh {sender_name}.")
                self.callbacks.on_history_add("RECEIVE", sender_name, f"{entry.file_name}", total_received_all, "Dibatalkan")
                return
            if start_frame.type != MessageType.FILE_START:
                raise ProtocolError("PROTOCOL_ERROR", "Diharapkan frame FILE_START.")

            writer = StagedFileWriter(
                dest_dir=self.download_dir,
                transfer_id=manifest.transfer_id,
                file_id=entry.file_id,
                raw_file_name=entry.file_name,
                duplicate_policy=dup_policy,
            )
            digest = hashlib.sha256()
            received_file = 0
            expected_chunk = 0
            expected_end_sha = entry.expected_sha256

            try:
                while True:
                    if self._cancel_event.is_set():
                        writer.abort()
                        self._send_cancel(adapter, session_id, manifest.transfer_id, "Dibatalkan di komputer.")
                        self.callbacks.on_history_add("RECEIVE", sender_name, entry.file_name, total_received_all, "Dibatalkan")
                        return

                    frame = read_frame(adapter)
                    if frame.type == MessageType.FILE_CHUNK:
                        fid, chunk_idx, chunk_data = decode_file_chunk_payload(frame.payload)
                        if fid != entry.file_id or chunk_idx != expected_chunk:
                            writer.abort()
                            self._send_file_error(adapter, session_id, manifest.transfer_id, entry.file_id, "PROTOCOL_ERROR", "Urutan chunk tidak valid.")
                            raise ProtocolError("PROTOCOL_ERROR", "Urutan chunk file tidak valid.")
                        expected_chunk += 1
                        if received_file + len(chunk_data) > entry.size_bytes:
                            writer.abort()
                            self._send_file_error(adapter, session_id, manifest.transfer_id, entry.file_id, "SIZE_MISMATCH", "Ukuran melebihi manifest.")
                            raise ProtocolError("SIZE_MISMATCH", "Ukuran file melebihi manifest.")
                        writer.write(chunk_data)
                        digest.update(chunk_data)
                        received_file += len(chunk_data)
                        total_received_all += len(chunk_data)

                        now = time.monotonic()
                        if now - last_emit >= 0.1 or received_file == entry.size_bytes:
                            last_emit = now
                            elapsed = max(0.001, now - start_time)
                            speed = (total_received_all / (1024 * 1024)) / elapsed
                            self.callbacks.on_progress(
                                TransferProgressEvent(
                                    direction="RECEIVE",
                                    peer_name=sender_name,
                                    file_name=entry.file_name,
                                    file_index=idx + 1,
                                    total_files=manifest.file_count,
                                    bytes_transferred=total_received_all,
                                    total_bytes=manifest.total_bytes,
                                    speed_mb_s=speed,
                                    status_text=f"Menerima {entry.file_name}...",
                                )
                            )
                    elif frame.type == MessageType.FILE_END:
                        fid, _sent_str, end_sha = decode_fields(frame.payload, expected_count=3)
                        if fid != entry.file_id:
                            writer.abort()
                            raise ProtocolError("PROTOCOL_ERROR", "File ID FILE_END tidak cocok.")
                        if end_sha:
                            expected_end_sha = end_sha
                        break
                    elif frame.type == MessageType.TRANSFER_CANCEL:
                        writer.abort()
                        self.callbacks.on_status(f"Transfer dibatalkan oleh {sender_name}.")
                        self.callbacks.on_history_add("RECEIVE", sender_name, entry.file_name, total_received_all, "Dibatalkan")
                        return
                    else:
                        writer.abort()
                        raise ProtocolError("PROTOCOL_ERROR", f"Frame tidak terduga: {frame.type}")

                actual_sha = digest.hexdigest().lower()
                if received_file != entry.size_bytes:
                    writer.abort()
                    self._send_file_error(adapter, session_id, manifest.transfer_id, entry.file_id, "SIZE_MISMATCH", "Ukuran file tidak cocok.")
                    raise ProtocolError("SIZE_MISMATCH", "Ukuran file tidak cocok.")
                if (entry.expected_sha256 and actual_sha != entry.expected_sha256.lower()) or (
                    not expected_end_sha or actual_sha != expected_end_sha.lower()
                ):
                    writer.abort()
                    self._send_file_error(adapter, session_id, manifest.transfer_id, entry.file_id, "SHA256_MISMATCH", "Verifikasi SHA-256 gagal.")
                    raise ProtocolError("SHA256_MISMATCH", "Verifikasi SHA-256 gagal.")

                saved_name, skipped = writer.commit()
                completed_names.append(saved_name)
                write_frame(
                    adapter,
                    ProtocolFrame(
                        type=MessageType.FILE_VERIFIED,
                        device_id=self.identity.device_id,
                        session_id=session_id,
                        request_id=manifest.transfer_id,
                        payload=encode_fields(entry.file_id, saved_name, "SKIPPED" if skipped else "COMMITTED"),
                    ),
                )
            except Exception:
                writer.abort()
                raise

        summary = completed_names[0] if len(completed_names) == 1 else f"{len(completed_names)} file"
        self.callbacks.on_progress(None)
        self.callbacks.on_status(f"Selesai menerima {summary} dari {sender_name} (SHA-256 terverifikasi).")
        self.callbacks.on_history_add("RECEIVE", sender_name, summary, total_received_all, "Selesai")

    def send_files_to_peer(
        self,
        host: str,
        port: int,
        peer_device_id: str,
        peer_display_name: str,
        file_paths: List[Path],
    ) -> None:
        """Connect to an Android ShareLish receiver over mutual TLS and send selected files."""
        self._cancel_event.clear()
        adapter: Optional[TlsSocketAdapter] = None
        try:
            self.callbacks.on_status(f"Menghubungkan ke {peer_display_name}...")
            raw_sock = socket.create_connection((host, port), timeout=10.0)
            _tune_socket(raw_sock)
            ssl_conn, tls_info = wrap_mutual_tls(raw_sock, self.identity, is_server=False, timeout_sec=15.0)
            adapter = TlsSocketAdapter(ssl_conn, timeout_sec=15.0)
            self._set_active_adapter(adapter)

            session_id = uuid.uuid4().hex[:16]
            request_id = uuid.uuid4().hex[:12]
            client_nonce = generate_nonce()

            write_frame(
                adapter,
                ProtocolFrame(
                    type=MessageType.HELLO,
                    device_id=self.identity.device_id,
                    session_id=session_id,
                    request_id=request_id,
                ),
            )
            hello_ack = read_frame(adapter)
            if hello_ack.type != MessageType.HELLO_ACK:
                raise ProtocolError("INVALID_HANDSHAKE", "Respons HELLO_ACK tidak valid.")
            _srv_name, _ver, server_nonce, claimed_fp = decode_fields(hello_ack.payload, expected_count=4)
            if claimed_fp.lower() != tls_info.peer_fingerprint_sha256.lower():
                raise ValueError("Fingerprint sertifikat server tidak cocok dengan sesi TLS.")

            write_frame(
                adapter,
                ProtocolFrame(
                    type=MessageType.SESSION_REQUEST,
                    device_id=self.identity.device_id,
                    session_id=session_id,
                    request_id=request_id,
                    payload=encode_fields(self.identity.display_name, client_nonce),
                ),
            )

            trust_status = self.trust_store.check_trust(peer_device_id, tls_info.peer_fingerprint_sha256)
            requires_code = trust_status != "TRUSTED"
            is_fp_changed = trust_status == "FINGERPRINT_CHANGED"
            old_rec = self.trust_store.get_record(peer_device_id) if is_fp_changed else None
            old_fp_short = format_short_fingerprint(old_rec["fingerprint_sha256"]) if old_rec else None
            peer_fp_short = format_short_fingerprint(tls_info.peer_fingerprint_sha256)

            self.callbacks.on_status(f"Menunggu persetujuan di {peer_display_name}...")
            adapter.settimeout(45.0)
            decision = read_frame(adapter)
            if decision.type == MessageType.SESSION_REJECT:
                self.callbacks.on_status(f"Koneksi ditolak oleh {peer_display_name}.")
                return
            if decision.type != MessageType.SESSION_APPROVE:
                raise ProtocolError("PROTOCOL_ERROR", "Respons persetujuan koneksi tidak valid.")

            session_token, approve_server_nonce = decode_fields(decision.payload, expected_count=2)
            if approve_server_nonce != server_nonce:
                raise ValueError("Nonce sesi tidak konsisten.")

            if requires_code:
                sas_code = derive_six_digit_sas_code(
                    sender_device_id=self.identity.device_id,
                    receiver_device_id=peer_device_id,
                    sender_cert_fp_sha256=tls_info.local_fingerprint_sha256,
                    receiver_cert_fp_sha256=tls_info.peer_fingerprint_sha256,
                    tls_protocol=tls_info.protocol,
                    tls_cipher_suite=tls_info.cipher_suite,
                    client_nonce=client_nonce,
                    server_nonce=server_nonce,
                )
                matched = self.callbacks.ask_outgoing_sas_match(
                    peer_display_name, peer_fp_short, sas_code, is_fp_changed, old_fp_short
                )
                if not matched:
                    write_frame(
                        adapter,
                        ProtocolFrame(
                            type=MessageType.CODE_VERIFY_REJECT,
                            device_id=self.identity.device_id,
                            session_id=session_id,
                            request_id=request_id,
                        ),
                    )
                    self.callbacks.on_status("Verifikasi kode keamanan dibatalkan.")
                    return
                write_frame(
                    adapter,
                    ProtocolFrame(
                        type=MessageType.CODE_VERIFY_CONFIRM,
                        device_id=self.identity.device_id,
                        session_id=session_id,
                        request_id=request_id,
                    ),
                )

            proof = compute_tls_bound_auth_proof(
                session_token=session_token,
                session_id=session_id,
                request_id=request_id,
                client_nonce=client_nonce,
                server_nonce=server_nonce,
                sender_cert_fp_sha256=tls_info.local_fingerprint_sha256,
                receiver_cert_fp_sha256=tls_info.peer_fingerprint_sha256,
                tls_protocol=tls_info.protocol,
            )
            write_frame(
                adapter,
                ProtocolFrame(
                    type=MessageType.AUTH_CONFIRM,
                    device_id=self.identity.device_id,
                    session_id=session_id,
                    request_id=request_id,
                    payload=encode_fields(proof),
                ),
            )
            auth_res = read_frame(adapter)
            if auth_res.type != MessageType.AUTH_OK:
                raise ProtocolError("AUTH_FAIL", f"Autentikasi ditolak oleh {peer_display_name}.")

            if requires_code:
                self.trust_store.save_trusted(peer_device_id, peer_display_name, tls_info.peer_fingerprint_sha256)
            else:
                self.trust_store.update_last_connected(peer_device_id, peer_display_name)

            # Build and send TRANSFER_MANIFEST
            transfer_id = uuid.uuid4().hex[:16]
            entries: List[TransferFileEntry] = []
            path_by_id = {}
            for idx, fp in enumerate(file_paths):
                fid = f"f{idx}_{uuid.uuid4().hex[:8]}"
                size = fp.stat().st_size
                mime, _ = mimetypes.guess_type(fp.name)
                entries.append(
                    TransferFileEntry(
                        file_id=fid,
                        file_name=sanitize_filename(fp.name),
                        size_bytes=size,
                        mime_type=mime or "application/octet-stream",
                    )
                )
                path_by_id[fid] = fp

            manifest = TransferManifest(transfer_id=transfer_id, session_id=session_id, files=entries)
            write_frame(
                adapter,
                ProtocolFrame(
                    type=MessageType.TRANSFER_MANIFEST,
                    device_id=self.identity.device_id,
                    session_id=session_id,
                    request_id=transfer_id,
                    payload=encode_manifest(manifest),
                ),
            )

            self.callbacks.on_status(f"Menunggu {peer_display_name} menyetujui {manifest.file_count} file...")
            manifest_decision = read_frame(adapter)
            if manifest_decision.type == MessageType.TRANSFER_REJECT:
                self.callbacks.on_status(f"Daftar file ditolak oleh {peer_display_name}.")
                return
            if manifest_decision.type != MessageType.TRANSFER_APPROVE:
                raise ProtocolError("PROTOCOL_ERROR", "Respons persetujuan daftar file tidak valid.")

            adapter.settimeout(None)
            total_sent_all = 0
            start_time = time.monotonic()
            last_emit = 0.0

            for idx, entry in enumerate(entries):
                src = path_by_id[entry.file_id]
                write_frame(
                    adapter,
                    ProtocolFrame(
                        type=MessageType.FILE_START,
                        device_id=self.identity.device_id,
                        session_id=session_id,
                        request_id=transfer_id,
                        payload=encode_fields(entry.file_id, str(entry.size_bytes), ""),
                    ),
                )

                digest = hashlib.sha256()
                sent_file = 0
                chunk_idx = 0
                with open(src, "rb") as fh:
                    while True:
                        if self._cancel_event.is_set():
                            self._send_cancel(adapter, session_id, transfer_id, "Dibatalkan di komputer.")
                            self.callbacks.on_history_add("SEND", peer_display_name, entry.file_name, total_sent_all, "Dibatalkan")
                            return
                        chunk = fh.read(DEFAULT_CHUNK_SIZE_BYTES)
                        if not chunk:
                            break
                        digest.update(chunk)
                        write_frame(
                            adapter,
                            ProtocolFrame(
                                type=MessageType.FILE_CHUNK,
                                device_id=self.identity.device_id,
                                session_id=session_id,
                                request_id=transfer_id,
                                payload=encode_file_chunk_payload(entry.file_id, chunk_idx, chunk),
                            ),
                        )
                        chunk_idx += 1
                        sent_file += len(chunk)
                        total_sent_all += len(chunk)

                        now = time.monotonic()
                        if now - last_emit >= 0.1 or sent_file == entry.size_bytes:
                            last_emit = now
                            elapsed = max(0.001, now - start_time)
                            speed = (total_sent_all / (1024 * 1024)) / elapsed
                            self.callbacks.on_progress(
                                TransferProgressEvent(
                                    direction="SEND",
                                    peer_name=peer_display_name,
                                    file_name=entry.file_name,
                                    file_index=idx + 1,
                                    total_files=manifest.file_count,
                                    bytes_transferred=total_sent_all,
                                    total_bytes=manifest.total_bytes,
                                    speed_mb_s=speed,
                                    status_text=f"Mengirim {entry.file_name}...",
                                )
                            )

                write_frame(
                    adapter,
                    ProtocolFrame(
                        type=MessageType.FILE_END,
                        device_id=self.identity.device_id,
                        session_id=session_id,
                        request_id=transfer_id,
                        payload=encode_fields(entry.file_id, str(sent_file), digest.hexdigest().lower()),
                    ),
                )

                verify_frame = read_frame(adapter)
                if verify_frame.type != MessageType.FILE_VERIFIED:
                    raise ProtocolError("SHA256_MISMATCH", f"Penerima gagal memverifikasi {entry.file_name}.")

            summary = entries[0].file_name if len(entries) == 1 else f"{len(entries)} file"
            self.callbacks.on_progress(None)
            self.callbacks.on_status(f"Selesai mengirim {summary} ke {peer_display_name} (terverifikasi).")
            self.callbacks.on_history_add("SEND", peer_display_name, summary, total_sent_all, "Selesai")
        except Exception as exc:
            self.callbacks.on_progress(None)
            self.callbacks.on_status(f"Gagal mengirim file: {exc}")
        finally:
            self._set_active_adapter(None)
            if adapter is not None:
                adapter.close()

    def _send_error(self, adapter: TlsSocketAdapter, code: str, message: str) -> None:
        try:
            write_frame(
                adapter,
                ProtocolFrame(
                    type=MessageType.ERROR,
                    device_id=self.identity.device_id,
                    session_id="",
                    request_id="",
                    payload=encode_fields(code, message),
                ),
            )
        except Exception:
            pass

    def _send_file_error(
        self, adapter: TlsSocketAdapter, session_id: str, transfer_id: str, file_id: str, code: str, msg: str
    ) -> None:
        try:
            write_frame(
                adapter,
                ProtocolFrame(
                    type=MessageType.FILE_ERROR,
                    device_id=self.identity.device_id,
                    session_id=session_id,
                    request_id=transfer_id,
                    payload=encode_fields(file_id, code, msg),
                ),
            )
        except Exception:
            pass

    def _send_cancel(self, adapter: TlsSocketAdapter, session_id: str, transfer_id: str, reason: str) -> None:
        try:
            write_frame(
                adapter,
                ProtocolFrame(
                    type=MessageType.TRANSFER_CANCEL,
                    device_id=self.identity.device_id,
                    session_id=session_id,
                    request_id=transfer_id,
                    payload=encode_fields(reason),
                ),
            )
        except Exception:
            pass


def _tune_socket(sock: socket.socket) -> None:
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 256 * 1024)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 256 * 1024)
    except OSError:
        pass
