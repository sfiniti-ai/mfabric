"""Network trust, mDNS zero-config discovery, reachback diagnostics, and mTLS HTTP client."""

from __future__ import annotations

import http.client
import ipaddress
import json
import os
import platform
import secrets
import socket
import socketserver
import ssl
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import ThreadingHTTPServer
from typing import Any, Iterable

import psutil

from .crypto_ca import cert_der_fingerprint_sha256, extract_cert_uri_sans

SERVICE_TYPE = "_mfabric-v3._tcp.local."
DISCOVERY_SCHEMA = b"mfabric.discovery.v3"
TRUSTED_NETWORKS_ENV = "MFABRIC_TRUSTED_NETWORKS"

_PRIVATE_SUPERNETS = tuple(
    ipaddress.ip_network((addr, prefix))
    for addr, prefix in (
        (0x0A000000, 8),       # 10.0.0.0/8
        (0x64400000, 10),      # 100.64.0.0/10 (Tailscale / Carrier-Grade Private Mesh)
        (0x7F000000, 8),       # 127.0.0.0/8
        (0xA9FE0000, 16),      # 169.254.0.0/16
        (0xAC100000, 12),      # 172.16.0.0/12
        (0xC0A80000, 16),      # 192.168.0.0/16
        (1, 128),              # ::1/128
        (0xFC000000000000000000000000000000, 7),
        (0xFE800000000000000000000000000000, 10),
    )
)


class MFabricHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def server_bind(self) -> None:
        """Bind socket without HTTPServer's blocking reverse-DNS socket.getfqdn() lookup."""
        socketserver.TCPServer.server_bind(self)
        host, port = self.server_address[:2]
        self.server_name = str(host or "localhost")
        self.server_port = int(port)


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


_DIRECT_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def direct_urlopen(req: str | urllib.request.Request, *, timeout: float = 10.0) -> Any:
    """Open an HTTP request bypassing system HTTP_PROXY/HTTPS_PROXY and refusing redirects."""
    return _DIRECT_OPENER.open(req, timeout=timeout)


def direct_json(
    url: str,
    *,
    method: str = "GET",
    payload: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
    timeout: float = 10.0,
    max_bytes: int = 4 * 1024 * 1024,
) -> dict[str, Any]:
    hdrs = {"Accept": "application/json", **(headers or {})}
    body = None
    if payload is not None:
        hdrs["Content-Type"] = "application/json"
        body = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(url, data=body, headers=hdrs, method=method)
    with direct_urlopen(req, timeout=timeout) as resp:
        raw = resp.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise ValueError("response_too_large")
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}


def is_trusted_peer_ip(host: str) -> bool:
    clean = str(host or "").strip().strip("[]").split("%", 1)[0].lower()
    if clean in {"localhost", "localhost.localdomain"}:
        return True
    try:
        addr = ipaddress.ip_address(clean)
    except ValueError:
        return False
    if addr.is_unspecified or addr.is_multicast or addr.is_reserved:
        return False
    return any(addr.version == net.version and addr in net for net in _PRIVATE_SUPERNETS)


def lan_ipv4_interfaces() -> list[tuple[str, str]]:
    """Return active private/mesh IPv4 `(iface_name, ip)` pairs, preferring Ethernet/Wi-Fi over link-local."""
    try:
        stats = psutil.net_if_stats()
        addrs = psutil.net_if_addrs()
    except OSError:
        return []
    found: list[tuple[str, str]] = []
    seen: set[str] = set()
    for name, items in addrs.items():
        if name not in stats or not stats[name].isup:
            continue
        for item in items:
            if item.family != socket.AF_INET:
                continue
            try:
                ip = ipaddress.IPv4Address(item.address)
            except ValueError:
                continue
            if ip.is_loopback or not is_trusted_peer_ip(str(ip)):
                continue
            if str(ip) not in seen:
                seen.add(str(ip))
                found.append((name, str(ip)))
    return sorted(
        found,
        key=lambda pair: (
            ipaddress.IPv4Address(pair[1]).is_link_local,
            ipaddress.IPv4Address(pair[1]) in ipaddress.ip_network("100.64.0.0/10"),
            pair[0].casefold(),
            int(ipaddress.IPv4Address(pair[1])),
        ),
    )


def default_lan_ipv4() -> str:
    candidates = lan_ipv4_interfaces()
    return candidates[0][1] if candidates else "127.0.0.1"


def probe_reachback(host: str, port: int, *, timeout_s: float = 1.5) -> dict[str, Any]:
    """Check whether TCP connect succeeds back to a peer's mTLS port (caller-only)."""
    if not is_trusted_peer_ip(host) or not (1 <= int(port) <= 65535):
        return {"reachable": False, "error": "untrusted_endpoint"}
    try:
        with socket.create_connection((host, int(port)), timeout=timeout_s):
            return {"reachable": True, "error": ""}
    except OSError as exc:
        err_no = getattr(exc, "errno", None)
        if platform.system().lower() == "darwin" and err_no == 65:
            return {"reachable": False, "error": "macos_local_network_permission"}
        return {"reachable": False, "error": type(exc).__name__.lower()}


def firewall_remediation_hint(port: int, *, error_code: str = "") -> str:
    sys_name = platform.system().lower()
    if sys_name == "darwin" and error_code == "macos_local_network_permission":
        return (
            "macOS Local Network privacy blocked the connection (Errno 65). "
            "Open System Settings > Privacy & Security > Local Network and enable your terminal/IDE."
        )
    if sys_name == "windows":
        return (
            f"Windows Firewall may block inbound mTLS port {int(port)}. Run in elevated PowerShell:\n"
            f'  New-NetFirewallRule -DisplayName "MFabric Helper mTLS ({int(port)})" '
            f"-Direction Inbound -Protocol TCP -LocalPort {int(port)} -Profile Private -Action Allow"
        )
    if sys_name == "linux":
        return f"If ufw/firewalld is active, allow TCP port {int(port)} from your private LAN subnet."
    return f"Allow inbound TCP port {int(port)} from your local network."


class PinnedMTLSConnection(http.client.HTTPSConnection):
    """mTLS HTTPS connection that verifies the peer's exact pinned X.509 fingerprint & URI SAN."""

    def __init__(
        self,
        host: str,
        port: int,
        *,
        ssl_context: ssl.SSLContext,
        expected_cert_sha256: str,
        expected_peer_id: str,
        timeout: float = 30.0,
    ) -> None:
        super().__init__(host=host, port=port, context=ssl_context, timeout=timeout)
        self.expected_cert_sha256 = expected_cert_sha256.lower()
        self.expected_peer_id = expected_peer_id
        self.negotiated_tls_version: str = ""
        self.negotiated_cipher: str = ""

    def connect(self) -> None:
        raw_sock = socket.create_connection((self.host, self.port), self.timeout, self.source_address)
        try:
            tls_sock = self._context.wrap_socket(raw_sock, server_hostname=self.host)
            cert_der = tls_sock.getpeercert(binary_form=True)
            if not cert_der:
                tls_sock.close()
                raise ssl.SSLCertVerificationError("peer_presented_no_certificate")
            actual_fp = cert_der_fingerprint_sha256(cert_der).lower()
            if actual_fp != self.expected_cert_sha256:
                tls_sock.close()
                raise ssl.SSLCertVerificationError("peer_certificate_fingerprint_mismatch")
            sans = extract_cert_uri_sans(cert_der)
            if f"urn:mfabric:peer:{self.expected_peer_id}" not in sans:
                tls_sock.close()
                raise ssl.SSLCertVerificationError("peer_uri_san_mismatch")
            self.negotiated_tls_version = str(tls_sock.version() or "")
            cipher = tls_sock.cipher()
            self.negotiated_cipher = str(cipher[0]) if cipher else ""
            self.sock = tls_sock
        except BaseException:
            raw_sock.close()
            raise


@dataclass(frozen=True)
class DiscoveredHost:
    label: str
    fabric_id: str
    address: str
    port: int

    @property
    def base_url(self) -> str:
        return f"http://{self.address}:{self.port}"


def _clean_label(value: str) -> str:
    return "".join(c for c in str(value or "")[:64] if c.isascii() and (c.isalnum() or c in " ._-"))[:48].strip() or "MFabric Host"


@contextmanager
def announce_fabric_host(*, address: str, port: int, fabric_id: str, enabled: bool = True):
    """Advertise the Host pairing listener over mDNS (no secrets or invite tokens advertised)."""
    zc = None
    info = None
    registered = False
    try:
        if enabled and is_trusted_peer_ip(address) and address != "127.0.0.1" and 1024 <= int(port) <= 65535:
            try:
                from zeroconf import IPVersion, ServiceInfo, Zeroconf

                info = ServiceInfo(
                    SERVICE_TYPE,
                    f"mfabric-{secrets.token_hex(4)}.{SERVICE_TYPE}",
                    addresses=[socket.inet_aton(address)],
                    port=int(port),
                    properties={
                        b"schema": DISCOVERY_SCHEMA,
                        b"label": _clean_label(socket.gethostname()).encode("ascii"),
                        b"fabric": str(fabric_id)[:32].encode("ascii"),
                    },
                )
                zc = Zeroconf(interfaces=[address], ip_version=IPVersion.V4Only)
                zc.register_service(info)
                registered = True
            except Exception:
                registered = False
        yield registered
    finally:
        if zc is not None:
            try:
                if registered and info is not None:
                    zc.unregister_service(info)
            except Exception:
                pass
            finally:
                zc.close()


def scan_fabric_hosts(*, duration_s: float = 2.0) -> list[DiscoveredHost]:
    interfaces = [ip for _, ip in lan_ipv4_interfaces() if not ip.startswith("100.")]
    if not interfaces:
        return []
    zc = None
    browser = None
    found_names: set[str] = set()
    lock = threading.Lock()

    class Listener:
        def add_service(self, _zc: Any, stype: str, name: str) -> None:
            if stype == SERVICE_TYPE and len(name) <= 255:
                with lock:
                    if len(found_names) < 32:
                        found_names.add(name)

        update_service = add_service

        def remove_service(self, _zc: Any, _stype: str, name: str) -> None:
            with lock:
                found_names.discard(name)

    try:
        from zeroconf import IPVersion, ServiceBrowser, Zeroconf

        zc = Zeroconf(interfaces=interfaces, ip_version=IPVersion.V4Only)
        browser = ServiceBrowser(zc, SERVICE_TYPE, listener=Listener())
        time.sleep(max(0.2, min(duration_s, 5.0)))
        with lock:
            names = list(found_names)
        hosts: dict[tuple[str, int], DiscoveredHost] = {}
        for name in names:
            info = zc.get_service_info(SERVICE_TYPE, name, timeout=250)
            if info is None or not isinstance(info.properties, dict):
                continue
            if info.properties.get(b"schema") != DISCOVERY_SCHEMA:
                continue
            label = _clean_label((info.properties.get(b"label") or b"").decode("utf-8", errors="ignore"))
            fab = (info.properties.get(b"fabric") or b"").decode("ascii", errors="ignore")[:32]
            for addr in info.parsed_addresses():
                if is_trusted_peer_ip(addr) and addr != "127.0.0.1" and 1024 <= int(info.port) <= 65535:
                    hosts[(addr, int(info.port))] = DiscoveredHost(label=label, fabric_id=fab, address=addr, port=int(info.port))
                    break
        return sorted(hosts.values(), key=lambda h: (h.label.casefold(), h.address, h.port))
    except Exception:
        return []
    finally:
        if browser is not None:
            try:
                browser.cancel()
            except Exception:
                pass
        if zc is not None:
            zc.close()
