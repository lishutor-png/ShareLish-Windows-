"""mDNS / DNS-SD advertisement and discovery compatible with Android ShareLish NSD (_sharelish._tcp.)."""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from dataclasses import dataclass
from typing import Callable, Dict, List, Optional

from zeroconf import IPVersion, ServiceBrowser, ServiceInfo, ServiceListener, Zeroconf


SERVICE_TYPE = "_sharelish._tcp.local."
PROTOCOL_VERSION = "1"
MAX_SERVICE_NAME_BYTES = 63
_UNSUPPORTED_DELIMS = re.compile(r"[./\\:;,@?#!*<>\"'`~]+")
_WHITESPACE_RUN = re.compile(r"\s+")
_NON_ALNUM_ID = re.compile(r"[^a-zA-Z0-9_-]")


def sanitize_service_name(raw_name: str) -> str:
    cleaned = "".join(ch for ch in raw_name if ord(ch) >= 0x20 and ord(ch) != 0x7F)
    cleaned = _UNSUPPORTED_DELIMS.sub(" ", cleaned)
    cleaned = _WHITESPACE_RUN.sub(" ", cleaned).strip()
    if not cleaned:
        return "ShareLish-PC"
    out = []
    size = 0
    for ch in cleaned:
        b = len(ch.encode("utf-8"))
        if size + b > MAX_SERVICE_NAME_BYTES:
            break
        out.append(ch)
        size += b
    return "".join(out).strip() or "ShareLish-PC"


def sanitize_device_id(raw_id: str) -> str:
    cleaned = _NON_ALNUM_ID.sub("", raw_id)[:24]
    return cleaned if len(cleaned) >= 4 else "pc_anon"


def get_local_ipv4_addresses() -> List[str]:
    """Return usable non-loopback local IPv4 addresses for mDNS advertisement."""
    addrs: List[str] = []
    # Preferred outbound route IP (no packet is sent over UDP)
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            ip = s.getsockname()[0]
            if ip and not ip.startswith("127.") and not ip.startswith("169.254."):
                addrs.append(ip)
    except OSError:
        pass

    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ip = info[4][0]
            if ip and ip not in addrs and not ip.startswith("127.") and not ip.startswith("169.254."):
                addrs.append(ip)
    except OSError:
        pass

    return addrs


@dataclass
class DiscoveredPeer:
    device_id: str
    display_name: str
    service_name: str
    host_address: str
    port: int
    last_seen: float


class ShareLishDiscoveryService:
    """Publishes this PC as _sharelish._tcp.local. and discovers nearby Android ShareLish devices."""

    def __init__(
        self,
        own_device_id: str,
        on_peers_changed: Callable[[List[DiscoveredPeer]], None],
    ):
        self._own_device_id = sanitize_device_id(own_device_id)
        self._on_peers_changed = on_peers_changed
        self._lock = threading.Lock()
        self._zc: Optional[Zeroconf] = None
        self._browser: Optional[ServiceBrowser] = None
        self._service_info: Optional[ServiceInfo] = None
        self._peers: Dict[str, DiscoveredPeer] = {}
        self._running = False

    def start(self, display_name: str, tcp_port: int) -> List[str]:
        self.stop()
        local_ips = get_local_ipv4_addresses()
        self._zc = Zeroconf(ip_version=IPVersion.V4Only)

        if tcp_port > 0 and local_ips:
            safe_name = sanitize_service_name(display_name)
            instance_name = f"{safe_name}.{SERVICE_TYPE}"
            # Avoid DNS-SD name collision on same network
            packed_addrs = [socket.inet_aton(ip) for ip in local_ips]
            props = {
                b"v": PROTOCOL_VERSION.encode("utf-8"),
                b"id": self._own_device_id.encode("utf-8"),
                b"name": safe_name.encode("utf-8"),
            }
            server_host = f"{self._own_device_id.replace('_', '-')}.local."
            info = ServiceInfo(
                type_=SERVICE_TYPE,
                name=instance_name,
                addresses=packed_addrs,
                port=tcp_port,
                properties=props,
                server=server_host,
            )
            try:
                self._zc.register_service(info, allow_name_change=True)
                self._service_info = info
            except Exception:
                # Try once with device_id suffix if hostname conflicted
                info = ServiceInfo(
                    type_=SERVICE_TYPE,
                    name=f"{safe_name}-{self._own_device_id[-4:]}.{SERVICE_TYPE}",
                    addresses=packed_addrs,
                    port=tcp_port,
                    properties=props,
                    server=server_host,
                )
                self._zc.register_service(info, allow_name_change=True)
                self._service_info = info

        listener = _PeerListener(self)
        self._browser = ServiceBrowser(self._zc, SERVICE_TYPE, listener)
        self._running = True
        return local_ips

    def refresh(self, display_name: str, tcp_port: int) -> List[str]:
        return self.start(display_name, tcp_port)

    def stop(self) -> None:
        self._running = False
        with self._lock:
            self._peers.clear()
        if self._browser is not None:
            try:
                self._browser.cancel()
            except Exception:
                pass
            self._browser = None
        if self._zc is not None:
            if self._service_info is not None:
                try:
                    self._zc.unregister_service(self._service_info)
                except Exception:
                    pass
                self._service_info = None
            try:
                self._zc.close()
            except Exception:
                pass
            self._zc = None
        self._notify()

    def _on_service_resolved(self, info: ServiceInfo) -> None:
        props = {}
        for k, v in (info.properties or {}).items():
            key = k.decode("utf-8", errors="ignore") if isinstance(k, bytes) else str(k)
            val = v.decode("utf-8", errors="ignore") if isinstance(v, bytes) else str(v)
            props[key.strip()] = val.strip()

        if props.get("v") != PROTOCOL_VERSION:
            return
        peer_id = props.get("id", "")
        if not re.match(r"^[a-zA-Z0-9_-]{4,32}$", peer_id):
            return
        if peer_id == self._own_device_id:
            return
        if not info.port or not (1 <= info.port <= 65535):
            return

        ip_str = ""
        for raw_addr in info.addresses:
            try:
                addr = ipaddress.ip_address(raw_addr)
                if addr.version == 4 and not addr.is_loopback and not addr.is_unspecified:
                    ip_str = str(addr)
                    break
            except ValueError:
                continue
        if not ip_str:
            return

        display_name = sanitize_service_name(props.get("name") or info.name.split(".")[0])
        peer = DiscoveredPeer(
            device_id=peer_id,
            display_name=display_name,
            service_name=info.name,
            host_address=ip_str,
            port=info.port,
            last_seen=time.time(),
        )
        with self._lock:
            self._peers[peer_id] = peer
        self._notify()

    def _on_service_removed(self, service_name: str) -> None:
        changed = False
        with self._lock:
            to_del = [pid for pid, p in self._peers.items() if p.service_name == service_name]
            for pid in to_del:
                del self._peers[pid]
                changed = True
        if changed:
            self._notify()

    def list_peers(self) -> List[DiscoveredPeer]:
        with self._lock:
            return sorted(self._peers.values(), key=lambda p: p.display_name.lower())

    def _notify(self) -> None:
        self._on_peers_changed(self.list_peers())


class _PeerListener(ServiceListener):
    def __init__(self, parent: ShareLishDiscoveryService):
        self._parent = parent

    def add_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        self._resolve(zc, type_, name)

    def update_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        self._resolve(zc, type_, name)

    def remove_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        self._parent._on_service_removed(name)

    def _resolve(self, zc: Zeroconf, type_: str, name: str) -> None:
        def _worker():
            try:
                info = zc.get_service_info(type_, name, timeout=3000)
                if info is not None:
                    self._parent._on_service_resolved(info)
            except Exception:
                pass

        threading.Thread(target=_worker, daemon=True).start()
