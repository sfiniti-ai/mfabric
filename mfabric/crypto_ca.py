"""Fabric Root CA, X.509 TLS 1.3 mTLS certificates, Ed25519 keys, and 6-word SAS pairing."""

from __future__ import annotations

import base64
import datetime as dt
import hashlib
import ipaddress
import json
import secrets
import ssl
import tempfile
import threading
import time
from collections import OrderedDict
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from .keystore import PrivateSecretStore, SecretNotFound, mfabric_home, write_private_file

WORDLIST_PATH = Path(__file__).resolve().parent / "wordlists" / "eff_large_wordlist.txt"
PAIRING_SCHEMA = "mfabric.pairing_request.v3"
MAX_CHALLENGE_NONCES = 256
CHALLENGE_TTL_S = 300.0

_WORDS_CACHE: tuple[str, ...] | None = None


def canonical_json(value: Mapping[str, Any]) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(str(text or "").encode("ascii"), validate=True)


def sha256_hex(data: bytes | str) -> str:
    raw = data.encode("utf-8") if isinstance(data, str) else data
    return hashlib.sha256(raw).hexdigest()


def _wordlist() -> tuple[str, ...]:
    global _WORDS_CACHE
    if _WORDS_CACHE is None:
        words: list[str] = []
        for line in WORDLIST_PATH.read_text(encoding="utf-8").splitlines():
            parts = line.strip().split()
            if len(parts) == 2 and parts[1].isalpha():
                words.append(parts[1].lower())
        if len(words) < 2048:
            raise RuntimeError("eff_wordlist_incomplete")
        _WORDS_CACHE = tuple(words)
    return _WORDS_CACHE


def compute_sas_phrase(
    *,
    fabric_id: str,
    ca_cert_pem: str,
    peer_id: str,
    peer_tls_public_pem: str,
    peer_sign_public_b64: str,
    challenge_nonce: str,
) -> str:
    """Derive a deterministic 6-word SAS binding BOTH Host CA and Helper TLS + Ed25519 keys."""
    words = _wordlist()
    transcript = canonical_json(
        {
            "schema": "mfabric.sas.v3",
            "fabric_id": str(fabric_id),
            "ca_cert_sha256": sha256_hex(ca_cert_pem.strip()),
            "peer_id": str(peer_id),
            "peer_tls_public_sha256": sha256_hex(peer_tls_public_pem.strip()),
            "peer_sign_public_b64": str(peer_sign_public_b64).strip(),
            "challenge_nonce": str(challenge_nonce).strip(),
        }
    )
    derived = HKDF(
        algorithm=hashes.SHA256(),
        length=18,
        salt=b"mfabric-v3-sas-transcript",
        info=b"six-word-sas",
    ).derive(transcript)
    chosen = [words[int.from_bytes(derived[i : i + 3], "big") % len(words)] for i in range(0, 18, 3)]
    return " ".join(chosen)


class ChallengeTable:
    """Thread-safe bounded multi-peer challenge table (eliminates v0.2 single-slot races)."""

    def __init__(self, *, max_entries: int = MAX_CHALLENGE_NONCES, ttl_s: float = CHALLENGE_TTL_S) -> None:
        self.max_entries = max_entries
        self.ttl_s = ttl_s
        self._lock = threading.Lock()
        self._active: OrderedDict[str, float] = OrderedDict()

    def _prune(self, now: float) -> None:
        expired = [nonce for nonce, exp in self._active.items() if exp <= now]
        for nonce in expired:
            self._active.pop(nonce, None)
        while len(self._active) >= self.max_entries:
            self._active.popitem(last=False)

    def mint(self) -> dict[str, Any]:
        now = time.time()
        nonce = secrets.token_urlsafe(24)
        expires_at_s = now + self.ttl_s
        with self._lock:
            self._prune(now)
            self._active[nonce] = expires_at_s
        return {"nonce": nonce, "expires_at_s": expires_at_s}

    def consume(self, nonce: str) -> bool:
        clean = str(nonce or "").strip()
        if len(clean) < 16:
            return False
        now = time.time()
        with self._lock:
            self._prune(now)
            exp = self._active.pop(clean, None)
            return exp is not None and exp > now


def generate_tls_keypair_pem() -> tuple[str, str]:
    key = ec.generate_private_key(ec.SECP256R1())
    priv_pem = key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    ).decode("ascii")
    pub_pem = key.public_key().public_bytes(
        serialization.Encoding.PEM,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return priv_pem, pub_pem


def generate_ed25519_keypair_b64() -> tuple[str, str]:
    key = ed25519.Ed25519PrivateKey.generate()
    priv_raw = key.private_bytes(
        serialization.Encoding.Raw,
        serialization.PrivateFormat.Raw,
        serialization.NoEncryption(),
    )
    pub_raw = key.public_key().public_bytes(
        serialization.Encoding.Raw,
        serialization.PublicFormat.Raw,
    )
    return b64e(priv_raw), b64e(pub_raw)


def ed25519_private_from_b64(seed_b64: str) -> ed25519.Ed25519PrivateKey:
    raw = b64d(seed_b64)
    if len(raw) != 32:
        raise ValueError("invalid_ed25519_seed")
    return ed25519.Ed25519PrivateKey.from_private_bytes(raw)


def ed25519_public_from_b64(pub_b64: str) -> ed25519.Ed25519PublicKey:
    raw = b64d(pub_b64)
    if len(raw) != 32:
        raise ValueError("invalid_ed25519_public_key")
    return ed25519.Ed25519PublicKey.from_public_bytes(raw)


def cert_pem_fingerprint_sha256(cert_pem: str) -> str:
    cert = x509.load_pem_x509_certificate(cert_pem.encode("ascii"))
    return cert.fingerprint(hashes.SHA256()).hex()


def cert_der_fingerprint_sha256(cert_der: bytes) -> str:
    cert = x509.load_der_x509_certificate(cert_der)
    return cert.fingerprint(hashes.SHA256()).hex()


def extract_cert_uri_sans(cert_der: bytes) -> tuple[str, ...]:
    cert = x509.load_der_x509_certificate(cert_der)
    try:
        ext = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        return tuple(ext.value.get_values_for_type(x509.UniformResourceIdentifier))
    except x509.ExtensionNotFound:
        return ()


def create_pairing_request(
    *,
    fabric_id: str,
    ca_cert_pem: str,
    challenge_nonce: str,
    peer_id: str,
    peer_label: str,
    device_class: str,
    host_ip: str,
    mtls_port: int,
    peer_tls_private_pem: str,
    peer_tls_public_pem: str,
    peer_sign_private_b64: str,
    peer_sign_public_b64: str,
    created_at_s: float | None = None,
) -> dict[str, Any]:
    """Build a dual-proof pairing request signed by both Helper Ed25519 and Helper TLS P-256 keys."""
    sas = compute_sas_phrase(
        fabric_id=fabric_id,
        ca_cert_pem=ca_cert_pem,
        peer_id=peer_id,
        peer_tls_public_pem=peer_tls_public_pem,
        peer_sign_public_b64=peer_sign_public_b64,
        challenge_nonce=challenge_nonce,
    )
    body: dict[str, Any] = {
        "schema": PAIRING_SCHEMA,
        "created_at_s": float(time.time() if created_at_s is None else created_at_s),
        "fabric_id": str(fabric_id),
        "challenge_nonce": str(challenge_nonce),
        "peer_id": str(peer_id),
        "peer_label": str(peer_label)[:64],
        "device_class": str(device_class)[:32],
        "endpoint": {"host": str(host_ip), "port": int(mtls_port)},
        "peer_tls_public_pem": peer_tls_public_pem.strip(),
        "peer_sign_public_b64": str(peer_sign_public_b64).strip(),
        "sas_phrase": sas,
    }
    digest_bytes = canonical_json(body)
    sign_key = ed25519_private_from_b64(peer_sign_private_b64)
    tls_key = serialization.load_pem_private_key(peer_tls_private_pem.encode("ascii"), password=None)
    if not isinstance(tls_key, ec.EllipticCurvePrivateKey):
        raise ValueError("invalid_tls_private_key")
    ed_sig = b64e(sign_key.sign(digest_bytes))
    tls_sig = b64e(tls_key.sign(digest_bytes, ec.ECDSA(hashes.SHA256())))
    return {
        **body,
        "ed25519_signature_b64": ed_sig,
        "tls_pop_signature_b64": tls_sig,
    }


def verify_pairing_request(
    request: Any,
    *,
    expected_fabric_id: str,
    ca_cert_pem: str,
    max_age_s: float = 300.0,
) -> tuple[bool, str]:
    """Fail-closed verifier that NEVER raises KeyError/ValueError on malformed input."""
    if not isinstance(request, Mapping):
        return False, "request_not_object"
    required = (
        "schema",
        "created_at_s",
        "fabric_id",
        "challenge_nonce",
        "peer_id",
        "peer_label",
        "device_class",
        "endpoint",
        "peer_tls_public_pem",
        "peer_sign_public_b64",
        "sas_phrase",
        "ed25519_signature_b64",
        "tls_pop_signature_b64",
    )
    if any(k not in request for k in required):
        return False, "missing_required_field"
    if request.get("schema") != PAIRING_SCHEMA:
        return False, "schema_mismatch"
    if str(request.get("fabric_id") or "") != expected_fabric_id:
        return False, "fabric_id_mismatch"
    try:
        created = float(request["created_at_s"])
    except (TypeError, ValueError):
        return False, "invalid_timestamp"
    now = time.time()
    if created > now + 30.0 or (now - created) > max_age_s:
        return False, "request_expired"
    peer_id = str(request.get("peer_id") or "").strip()
    if not peer_id or len(peer_id) > 64 or any(not (c.isalnum() or c in "-_.") for c in peer_id):
        return False, "invalid_peer_id"
    endpoint = request.get("endpoint")
    if not isinstance(endpoint, Mapping):
        return False, "invalid_endpoint"
    try:
        port = int(endpoint.get("port") or 0)
    except (TypeError, ValueError):
        return False, "invalid_port"
    if not (1 <= port <= 65535):
        return False, "port_out_of_bounds"

    try:
        expected_sas = compute_sas_phrase(
            fabric_id=expected_fabric_id,
            ca_cert_pem=ca_cert_pem,
            peer_id=peer_id,
            peer_tls_public_pem=str(request["peer_tls_public_pem"]),
            peer_sign_public_b64=str(request["peer_sign_public_b64"]),
            challenge_nonce=str(request["challenge_nonce"]),
        )
    except Exception:
        return False, "sas_computation_failed"
    if str(request.get("sas_phrase") or "") != expected_sas:
        return False, "sas_mismatch"

    body = {k: request[k] for k in required[:-2]}
    canonical = canonical_json(body)
    try:
        ed_pub = ed25519_public_from_b64(str(request["peer_sign_public_b64"]))
        ed_pub.verify(b64d(str(request["ed25519_signature_b64"])), canonical)
    except Exception:
        return False, "ed25519_signature_invalid"

    try:
        tls_pub = serialization.load_pem_public_key(str(request["peer_tls_public_pem"]).strip().encode("ascii"))
        if not isinstance(tls_pub, ec.EllipticCurvePublicKey) or not isinstance(tls_pub.curve, ec.SECP256R1):
            return False, "tls_key_wrong_curve"
        tls_pub.verify(b64d(str(request["tls_pop_signature_b64"])), canonical, ec.ECDSA(hashes.SHA256()))
    except Exception:
        return False, "tls_pop_signature_invalid"

    return True, "ok"


@dataclass(frozen=True)
class FabricAuthority:
    fabric_id: str
    ca_cert_pem: str
    ca_private_pem: str
    host_cert_pem: str
    host_tls_private_pem: str
    host_sign_private_b64: str
    host_sign_public_b64: str

    @property
    def host_sign_key_id(self) -> str:
        return f"host:{self.fabric_id}"

    def issue_peer_certificate(
        self,
        *,
        peer_id: str,
        peer_tls_public_pem: str,
        peer_sign_public_b64: str,
        ip_addresses: Iterable[str] = (),
        validity_days: int = 365,
    ) -> dict[str, Any]:
        ca_key = serialization.load_pem_private_key(self.ca_private_pem.encode("ascii"), password=None)
        ca_cert = x509.load_pem_x509_certificate(self.ca_cert_pem.encode("ascii"))
        peer_pub = serialization.load_pem_public_key(peer_tls_public_pem.strip().encode("ascii"))
        if not isinstance(ca_key, ec.EllipticCurvePrivateKey) or not isinstance(peer_pub, ec.EllipticCurvePublicKey):
            raise ValueError("expected_ec_keys")

        now = dt.datetime.now(dt.timezone.utc)
        serial = x509.random_serial_number()
        sans: list[x509.GeneralName] = [
            x509.UniformResourceIdentifier(f"urn:mfabric:fabric:{self.fabric_id}"),
            x509.UniformResourceIdentifier(f"urn:mfabric:peer:{peer_id}"),
            x509.UniformResourceIdentifier(f"urn:mfabric:ed25519:{peer_sign_public_b64}"),
            x509.DNSName("localhost"),
        ]
        seen_ips: set[str] = set()
        for raw_ip in ("127.0.0.1", *ip_addresses):
            try:
                addr = ipaddress.ip_address(str(raw_ip).strip())
            except ValueError:
                continue
            if str(addr) not in seen_ips:
                seen_ips.add(str(addr))
                sans.append(x509.IPAddress(addr))

        cert = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"peer:{peer_id}"[:64])]))
            .issuer_name(ca_cert.subject)
            .public_key(peer_pub)
            .serial_number(serial)
            .not_valid_before(now - dt.timedelta(minutes=5))
            .not_valid_after(now + dt.timedelta(days=max(1, validity_days)))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=True,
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
            .add_extension(x509.SubjectAlternativeName(sans), critical=False)
            .sign(private_key=ca_key, algorithm=hashes.SHA256())
        )
        cert_pem = cert.public_bytes(serialization.Encoding.PEM).decode("ascii")
        return {
            "cert_pem": cert_pem,
            "serial_hex": format(serial, "x"),
            "cert_sha256": cert.fingerprint(hashes.SHA256()).hex(),
            "expires_at_s": cert.not_valid_after_utc.timestamp(),
        }


def _issue_ca_and_host_certs() -> FabricAuthority:
    now = dt.datetime.now(dt.timezone.utc)
    ca_key = ec.generate_private_key(ec.SECP256R1())
    spki_der = ca_key.public_key().public_bytes(
        serialization.Encoding.DER,
        serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    fabric_id = "fab-" + hashlib.sha256(spki_der).hexdigest()[:16]
    subject = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "MFabric Local Mesh"),
            x509.NameAttribute(NameOID.COMMON_NAME, f"MFabric Root CA ({fabric_id})"),
        ]
    )
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=3650))
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()), critical=False)
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    host_tls_key = ec.generate_private_key(ec.SECP256R1())
    host_sign_priv_b64, host_sign_pub_b64 = generate_ed25519_keypair_b64()
    host_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"host:{fabric_id}")]))
        .issuer_name(ca_cert.subject)
        .public_key(host_tls_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(minutes=5))
        .not_valid_after(now + dt.timedelta(days=1825))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=True,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .add_extension(
            x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH, ExtendedKeyUsageOID.SERVER_AUTH]),
            critical=False,
        )
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.UniformResourceIdentifier(f"urn:mfabric:fabric:{fabric_id}"),
                    x509.UniformResourceIdentifier(f"urn:mfabric:host:{fabric_id}"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(private_key=ca_key, algorithm=hashes.SHA256())
    )

    return FabricAuthority(
        fabric_id=fabric_id,
        ca_cert_pem=ca_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        ca_private_pem=ca_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii"),
        host_cert_pem=host_cert.public_bytes(serialization.Encoding.PEM).decode("ascii"),
        host_tls_private_pem=host_tls_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        ).decode("ascii"),
        host_sign_private_b64=host_sign_priv_b64,
        host_sign_public_b64=host_sign_pub_b64,
    )


def load_or_create_authority(home: str | Path | None = None) -> FabricAuthority:
    store = PrivateSecretStore(home)
    try:
        raw = json.loads(store.get_secret("fabric_authority.v3"))
        return FabricAuthority(
            fabric_id=str(raw["fabric_id"]),
            ca_cert_pem=str(raw["ca_cert_pem"]),
            ca_private_pem=str(raw["ca_private_pem"]),
            host_cert_pem=str(raw["host_cert_pem"]),
            host_tls_private_pem=str(raw["host_tls_private_pem"]),
            host_sign_private_b64=str(raw["host_sign_private_b64"]),
            host_sign_public_b64=str(raw["host_sign_public_b64"]),
        )
    except (SecretNotFound, KeyError, ValueError, TypeError):
        auth = _issue_ca_and_host_certs()
        store.set_secret(
            "fabric_authority.v3",
            json.dumps(
                {
                    "fabric_id": auth.fabric_id,
                    "ca_cert_pem": auth.ca_cert_pem,
                    "ca_private_pem": auth.ca_private_pem,
                    "host_cert_pem": auth.host_cert_pem,
                    "host_tls_private_pem": auth.host_tls_private_pem,
                    "host_sign_private_b64": auth.host_sign_private_b64,
                    "host_sign_public_b64": auth.host_sign_public_b64,
                },
                separators=(",", ":"),
            ),
        )
        return auth


def _load_cert_chain_into_context(
    ctx: ssl.SSLContext,
    *,
    cert_pem: str,
    key_pem: str,
    work_dir: Path | None = None,
) -> None:
    base = work_dir or Path(tempfile.mkdtemp(prefix="mfab-tls-"))
    cert_file = write_private_file(base / f"cert-{secrets.token_hex(6)}.pem", cert_pem)
    key_file = write_private_file(base / f"key-{secrets.token_hex(6)}.pem", key_pem)
    try:
        ctx.load_cert_chain(certfile=str(cert_file), keyfile=str(key_file))
    finally:
        cert_file.unlink(missing_ok=True)
        key_file.unlink(missing_ok=True)


def build_helper_server_ssl_context(
    *,
    ca_cert_pem: str,
    peer_cert_pem: str,
    peer_tls_private_pem: str,
    home: str | Path | None = None,
) -> ssl.SSLContext:
    """Create a strict TLS 1.3 mutual-TLS server context requiring a Fabric-signed client cert."""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=ca_cert_pem)
    tls_tmp = mfabric_home(home) / "tls_tmp"
    _load_cert_chain_into_context(ctx, cert_pem=peer_cert_pem, key_pem=peer_tls_private_pem, work_dir=tls_tmp)
    return ctx


def build_host_client_ssl_context(
    authority: FabricAuthority,
    *,
    home: str | Path | None = None,
) -> ssl.SSLContext:
    """Create a strict TLS 1.3 mutual-TLS client context presenting the Host certificate.

    Hostname matching is disabled in favor of strict CA verification PLUS explicit post-handshake
    leaf-certificate SHA-256 & URI-SAN pinning against the non-revoked peer table, so DHCP IP
    changes never break cryptographic device binding.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.load_verify_locations(cadata=authority.ca_cert_pem)
    tls_tmp = mfabric_home(home) / "tls_tmp"
    _load_cert_chain_into_context(
        ctx,
        cert_pem=authority.host_cert_pem,
        key_pem=authority.host_tls_private_pem,
        work_dir=tls_tmp,
    )
    return ctx
