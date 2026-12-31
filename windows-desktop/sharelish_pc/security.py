"""Mutual TLS 1.3/1.2 identity, certificate pinning, SAS code, and HMAC auth for ShareLish Windows."""

from __future__ import annotations

import base64
import datetime
import hashlib
import hmac
import json
import os
import secrets
import socket
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Optional, Tuple

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID
from OpenSSL import SSL, crypto


SUBJECT_CN_PREFIX = "ShareLish-"
MIN_EC_KEY_BITS = 256
MIN_RSA_KEY_BITS = 2048
APP_DIR_NAME = ".sharelish_windows"

# Maps OpenSSL TLS 1.2 cipher names to IANA/JSSE names used by Android Conscrypt
_OPENSSL_TO_IANA_TLS12_CIPHERS = {
    "ECDHE-ECDSA-AES128-GCM-SHA256": "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    "ECDHE-ECDSA-AES256-GCM-SHA384": "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    "ECDHE-ECDSA-CHACHA20-POLY1305": "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
    "ECDHE-RSA-AES128-GCM-SHA256": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384": "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    "ECDHE-RSA-CHACHA20-POLY1305": "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
}


def get_app_data_dir() -> Path:
    base = Path(os.environ.get("APPDATA", Path.home())) / "ShareLish"
    base.mkdir(parents=True, exist_ok=True)
    return base


def format_short_fingerprint(full_hex: str) -> str:
    cleaned = "".join(ch for ch in full_hex.lower() if ch in "0123456789abcdef")
    prefix = cleaned[:16].upper()
    return " ".join(prefix[i : i + 4] for i in range(0, len(prefix), 4))


def compute_cert_fingerprint_sha256(cert: x509.Certificate) -> str:
    der = cert.public_bytes(serialization.Encoding.DER)
    return hashlib.sha256(der).hexdigest().lower()


def extract_common_name(cert: x509.Certificate) -> Optional[str]:
    attrs = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    if not attrs:
        return None
    val = str(attrs[0].value).strip()
    return val or None


def validate_peer_certificate(cert: x509.Certificate) -> Tuple[str, str]:
    """Validate peer certificate matching Android CertificateValidator rules.

    Returns (fingerprint_sha256_hex, common_name).
    Raises ValueError on any invalid, expired, weak, or non-ShareLish certificate.
    """
    now = datetime.datetime.now(datetime.timezone.utc)
    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before.replace(
        tzinfo=datetime.timezone.utc
    )
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after.replace(
        tzinfo=datetime.timezone.utc
    )
    if now < not_before:
        raise ValueError("Sertifikat perangkat peer belum berlaku (periksa jam komputer/HP).")
    if now > not_after:
        raise ValueError("Sertifikat perangkat peer sudah kedaluwarsa.")

    pub_key = cert.public_key()
    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        if pub_key.key_size < MIN_EC_KEY_BITS:
            raise ValueError(f"Ukuran kunci EC terlalu kecil ({pub_key.key_size} bit).")
    elif isinstance(pub_key, rsa.RSAPublicKey):
        if pub_key.key_size < MIN_RSA_KEY_BITS:
            raise ValueError(f"Ukuran kunci RSA terlalu kecil ({pub_key.key_size} bit).")
    else:
        raise ValueError("Algoritma kunci publik sertifikat tidak didukung.")

    # Verify cryptographic self-signature
    if isinstance(pub_key, ec.EllipticCurvePublicKey):
        pub_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            ec.ECDSA(cert.signature_hash_algorithm),
        )
    elif isinstance(pub_key, rsa.RSAPublicKey):
        from cryptography.hazmat.primitives.asymmetric import padding

        pub_key.verify(
            cert.signature,
            cert.tbs_certificate_bytes,
            padding.PKCS1v15(),
            cert.signature_hash_algorithm,
        )

    cn = extract_common_name(cert)
    if not cn or not cn.startswith(SUBJECT_CN_PREFIX):
        raise ValueError("Sertifikat bukan identitas perangkat ShareLish.")

    return compute_cert_fingerprint_sha256(cert), cn


def normalize_cipher_name(openssl_cipher: str, protocol: str) -> str:
    if protocol == "TLSv1.3":
        return openssl_cipher
    return _OPENSSL_TO_IANA_TLS12_CIPHERS.get(openssl_cipher, openssl_cipher)


def generate_nonce(nbytes: int = 16) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(nbytes)).rstrip(b"=").decode("ascii")


def generate_session_token(nbytes: int = 32) -> str:
    return base64.urlsafe_b64encode(secrets.token_bytes(nbytes)).rstrip(b"=").decode("ascii")


def derive_six_digit_sas_code(
    sender_device_id: str,
    receiver_device_id: str,
    sender_cert_fp_sha256: str,
    receiver_cert_fp_sha256: str,
    tls_protocol: str,
    tls_cipher_suite: str,
    client_nonce: str,
    server_nonce: str,
) -> str:
    material = "|".join(
        [
            "SHARELISH-TLS-SAS-V1",
            tls_protocol,
            tls_cipher_suite,
            sender_device_id,
            receiver_device_id,
            sender_cert_fp_sha256.lower(),
            receiver_cert_fp_sha256.lower(),
            client_nonce,
            server_nonce,
        ]
    )
    digest = hashlib.sha256(material.encode("utf-8")).digest()
    raw_int = ((digest[0] & 0x7F) << 24) | (digest[1] << 16) | (digest[2] << 8) | digest[3]
    six = raw_int % 1_000_000
    return f"{six // 1000:03d} {six % 1000:03d}"


def compute_tls_bound_auth_proof(
    session_token: str,
    session_id: str,
    request_id: str,
    client_nonce: str,
    server_nonce: str,
    sender_cert_fp_sha256: str,
    receiver_cert_fp_sha256: str,
    tls_protocol: str,
) -> str:
    message = "|".join(
        [
            "SLSH-TLS-AUTH-V1",
            session_id,
            request_id,
            client_nonce,
            server_nonce,
            sender_cert_fp_sha256.lower(),
            receiver_cert_fp_sha256.lower(),
            tls_protocol,
        ]
    )
    mac = hmac.new(
        session_token.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return base64.urlsafe_b64encode(mac).rstrip(b"=").decode("ascii")


def verify_tls_bound_auth_proof(
    expected_token: str,
    session_id: str,
    request_id: str,
    client_nonce: str,
    server_nonce: str,
    sender_cert_fp_sha256: str,
    receiver_cert_fp_sha256: str,
    tls_protocol: str,
    provided_proof: str,
) -> bool:
    if not expected_token or not provided_proof:
        return False
    expected = compute_tls_bound_auth_proof(
        session_token=expected_token,
        session_id=session_id,
        request_id=request_id,
        client_nonce=client_nonce,
        server_nonce=server_nonce,
        sender_cert_fp_sha256=sender_cert_fp_sha256,
        receiver_cert_fp_sha256=receiver_cert_fp_sha256,
        tls_protocol=tls_protocol,
    )
    return hmac.compare_digest(expected.encode("utf-8"), provided_proof.encode("utf-8"))


@dataclass
class DeviceIdentity:
    device_id: str
    display_name: str
    private_key: ec.EllipticCurvePrivateKey
    certificate: x509.Certificate
    fingerprint_sha256: str


@dataclass
class VerifiedTlsInfo:
    protocol: str
    cipher_suite: str
    peer_fingerprint_sha256: str
    local_fingerprint_sha256: str
    peer_common_name: str


def _default_pc_name() -> str:
    host = socket.gethostname().strip() or "Windows-PC"
    return host[:32]


def load_or_create_identity(data_dir: Optional[Path] = None) -> DeviceIdentity:
    base = data_dir or get_app_data_dir()
    base.mkdir(parents=True, exist_ok=True)
    meta_path = base / "identity.json"
    key_path = base / "device_key.pem"
    cert_path = base / "device_cert.pem"

    device_id = ""
    display_name = ""
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
            device_id = str(meta.get("device_id", "")).strip()
            display_name = str(meta.get("display_name", "")).strip()
        except Exception:
            pass

    if not device_id or len(device_id) < 4:
        device_id = f"pc_{secrets.token_hex(6)}"
    if not display_name:
        display_name = _default_pc_name()

    meta_path.write_text(
        json.dumps({"device_id": device_id, "display_name": display_name}, indent=2),
        encoding="utf-8",
    )

    if key_path.exists() and cert_path.exists():
        try:
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            fp, _ = validate_peer_certificate(cert)
            if isinstance(key, ec.EllipticCurvePrivateKey):
                return DeviceIdentity(
                    device_id=device_id,
                    display_name=display_name,
                    private_key=key,
                    certificate=cert,
                    fingerprint_sha256=fp,
                )
        except Exception:
            pass

    # Generate new EC P-256 self-signed certificate matching Android CertificateValidator
    private_key = ec.generate_private_key(ec.SECP256R1())
    short_id = "".join(ch for ch in device_id if ch.isalnum())[:12] or "windows"
    subject = issuer = x509.Name(
        [x509.NameAttribute(NameOID.COMMON_NAME, f"{SUBJECT_CN_PREFIX}{short_id}")]
    )
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(issuer)
        .public_key(private_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(minutes=5))
        .not_valid_after(now + datetime.timedelta(days=730))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH, ExtendedKeyUsageOID.CLIENT_AUTH]),
            critical=False,
        )
        .sign(private_key, hashes.SHA256())
    )

    key_path.write_bytes(
        private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    return DeviceIdentity(
        device_id=device_id,
        display_name=display_name,
        private_key=private_key,
        certificate=cert,
        fingerprint_sha256=compute_cert_fingerprint_sha256(cert),
    )


def save_display_name(new_name: str, data_dir: Optional[Path] = None) -> None:
    base = data_dir or get_app_data_dir()
    meta_path = base / "identity.json"
    meta = {}
    if meta_path.exists():
        try:
            meta = json.loads(meta_path.read_text(encoding="utf-8"))
        except Exception:
            pass
    meta["display_name"] = new_name.strip()[:40] or _default_pc_name()
    meta_path.write_text(json.dumps(meta, indent=2), encoding="utf-8")


class TrustedPeerStore:
    """Stores pinned SHA-256 certificate fingerprints for verified ShareLish peers."""

    def __init__(self, path: Optional[Path] = None):
        self._path = path or (get_app_data_dir() / "trusted_peers.json")
        self._records: Dict[str, dict] = {}
        self._load()

    def _load(self) -> None:
        if self._path.exists():
            try:
                data = json.loads(self._path.read_text(encoding="utf-8"))
                if isinstance(data, dict):
                    self._records = data
            except Exception:
                self._records = {}

    def _save(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self._records, indent=2), encoding="utf-8")
        os.replace(tmp, self._path)

    def check_trust(self, peer_device_id: str, fingerprint_sha256: str) -> str:
        """Return 'TRUSTED', 'UNKNOWN', or 'FINGERPRINT_CHANGED'."""
        rec = self._records.get(peer_device_id)
        if not rec:
            return "UNKNOWN"
        stored = str(rec.get("fingerprint_sha256", "")).lower()
        if hmac.compare_digest(stored.encode("ascii"), fingerprint_sha256.lower().encode("ascii")):
            return "TRUSTED"
        return "FINGERPRINT_CHANGED"

    def get_record(self, peer_device_id: str) -> Optional[dict]:
        return self._records.get(peer_device_id)

    def save_trusted(self, peer_device_id: str, display_name: str, fingerprint_sha256: str) -> None:
        now_ms = int(time.time() * 1000)
        existing = self._records.get(peer_device_id)
        self._records[peer_device_id] = {
            "peer_device_id": peer_device_id,
            "display_name": display_name,
            "fingerprint_sha256": fingerprint_sha256.lower(),
            "first_trusted_ms": existing["first_trusted_ms"] if existing else now_ms,
            "last_connected_ms": now_ms,
        }
        self._save()

    def update_last_connected(self, peer_device_id: str, display_name: str) -> None:
        if peer_device_id in self._records:
            self._records[peer_device_id]["display_name"] = display_name
            self._records[peer_device_id]["last_connected_ms"] = int(time.time() * 1000)
            self._save()

    def revoke(self, peer_device_id: str) -> None:
        if peer_device_id in self._records:
            del self._records[peer_device_id]
            self._save()

    def clear_all(self) -> None:
        self._records.clear()
        self._save()

    def list_all(self) -> list:
        return list(self._records.values())


def _create_openssl_context(identity: DeviceIdentity, is_server: bool) -> SSL.Context:
    """Create a mutual-TLS 1.2/1.3 pyOpenSSL context matching Android PinningPeerTrustManager."""
    method = SSL.TLS_SERVER_METHOD if is_server else SSL.TLS_CLIENT_METHOD
    ctx = SSL.Context(method)
    ctx.set_min_proto_version(SSL.TLS1_2_VERSION)
    ctx.set_max_proto_version(SSL.TLS1_3_VERSION)

    pkey = crypto.PKey.from_cryptography_key(identity.private_key)
    x509_cert = crypto.X509.from_cryptography(identity.certificate)
    ctx.use_privatekey(pkey)
    ctx.use_certificate(x509_cert)
    ctx.check_privatekey()

    # Request peer certificate on BOTH server and client.
    # Allow ONLY depth-0 self-signed cert through OpenSSL chain check; we strictly validate
    # validity window, key strength, self-signature, CN prefix, and SHA-256 pin/SAS immediately after.
    def verify_cb(conn, cert, errnum, errdepth, ok):
        if ok:
            return True
        if errdepth == 0 and errnum in (18, 19, 20, 21):  # self-signed / depth-0 untrusted root
            return True
        return False

    ctx.set_verify(SSL.VERIFY_PEER | SSL.VERIFY_FAIL_IF_NO_PEER_CERT, verify_cb)
    return ctx


def wrap_mutual_tls(
    raw_sock: socket.socket,
    identity: DeviceIdentity,
    is_server: bool,
    timeout_sec: float = 15.0,
) -> Tuple[SSL.Connection, VerifiedTlsInfo]:
    """Upgrade a connected TCP socket to mutual TLS 1.2/1.3 and strictly verify peer certificate."""
    raw_sock.settimeout(timeout_sec)
    ctx = _create_openssl_context(identity, is_server=is_server)
    ssl_conn = SSL.Connection(ctx, raw_sock)
    if is_server:
        ssl_conn.set_accept_state()
    else:
        ssl_conn.set_connect_state()

    ssl_conn.do_handshake()

    peer_openssl_cert = ssl_conn.get_peer_certificate()
    if peer_openssl_cert is None:
        ssl_conn.close()
        raise ValueError("Sertifikat peer tidak dikirim saat handshake TLS.")

    peer_cert = peer_openssl_cert.to_cryptography()
    peer_fp, peer_cn = validate_peer_certificate(peer_cert)

    proto = ssl_conn.get_protocol_version_name()
    raw_cipher = ssl_conn.get_cipher_name() or ""
    cipher_suite = normalize_cipher_name(raw_cipher, proto)

    if proto not in ("TLSv1.3", "TLSv1.2"):
        ssl_conn.close()
        raise ValueError(f"Versi TLS tidak didukung: {proto}")

    return ssl_conn, VerifiedTlsInfo(
        protocol=proto,
        cipher_suite=cipher_suite,
        peer_fingerprint_sha256=peer_fp,
        local_fingerprint_sha256=identity.fingerprint_sha256,
        peer_common_name=peer_cn,
    )
