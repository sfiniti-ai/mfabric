"""Cryptographic CA, 6-word SAS MITM binding, concurrent challenges, and fail-closed pairing tests."""

from __future__ import annotations

from pathlib import Path

from mfabric.crypto_ca import (
    ChallengeTable,
    compute_sas_phrase,
    create_pairing_request,
    generate_ed25519_keypair_b64,
    generate_tls_keypair_pem,
    load_or_create_authority,
    verify_pairing_request,
)


def test_sas_binds_both_host_ca_and_helper_keys(tmp_path: Path) -> None:
    auth1 = load_or_create_authority(tmp_path / "h1")
    auth2 = load_or_create_authority(tmp_path / "h2")
    tls_priv, tls_pub = generate_tls_keypair_pem()
    _, tls_pub_other = generate_tls_keypair_pem()
    _, ed_pub = generate_ed25519_keypair_b64()

    sas_legit = compute_sas_phrase(
        fabric_id=auth1.fabric_id,
        ca_cert_pem=auth1.ca_cert_pem,
        peer_id="gpu-box",
        peer_tls_public_pem=tls_pub,
        peer_sign_public_b64=ed_pub,
        challenge_nonce="nonce-1234567890abcdef",
    )
    assert len(sas_legit.split()) == 6

    # Substituting a MITM Host CA must change the 6-word SAS
    sas_mitm_ca = compute_sas_phrase(
        fabric_id=auth1.fabric_id,
        ca_cert_pem=auth2.ca_cert_pem,
        peer_id="gpu-box",
        peer_tls_public_pem=tls_pub,
        peer_sign_public_b64=ed_pub,
        challenge_nonce="nonce-1234567890abcdef",
    )
    assert sas_mitm_ca != sas_legit

    # Substituting a MITM Peer TLS key must also change the 6-word SAS
    sas_mitm_peer = compute_sas_phrase(
        fabric_id=auth1.fabric_id,
        ca_cert_pem=auth1.ca_cert_pem,
        peer_id="gpu-box",
        peer_tls_public_pem=tls_pub_other,
        peer_sign_public_b64=ed_pub,
        challenge_nonce="nonce-1234567890abcdef",
    )
    assert sas_mitm_peer != sas_legit


def test_concurrent_challenge_table_no_overwrite() -> None:
    table = ChallengeTable(max_entries=16, ttl_s=60.0)
    c1 = table.mint()["nonce"]
    c2 = table.mint()["nonce"]
    c3 = table.mint()["nonce"]
    assert len({c1, c2, c3}) == 3
    # Consuming out of order works (no single-slot race) and is strictly single-use
    assert table.consume(c2) is True
    assert table.consume(c1) is True
    assert table.consume(c3) is True
    assert table.consume(c2) is False


def test_verify_pairing_request_never_raises_on_hostile_inputs(tmp_path: Path) -> None:
    auth = load_or_create_authority(tmp_path / "host")
    tls_priv, tls_pub = generate_tls_keypair_pem()
    ed_priv, ed_pub = generate_ed25519_keypair_b64()
    req = create_pairing_request(
        fabric_id=auth.fabric_id,
        ca_cert_pem=auth.ca_cert_pem,
        challenge_nonce="nonce-abcdefghijklmnop",
        peer_id="mac-m4",
        peer_label="MacBook M4",
        device_class="laptop",
        host_ip="192.0.2.25",
        mtls_port=8789,
        peer_tls_private_pem=tls_priv,
        peer_tls_public_pem=tls_pub,
        peer_sign_private_b64=ed_priv,
        peer_sign_public_b64=ed_pub,
    )
    ok, code = verify_pairing_request(req, expected_fabric_id=auth.fabric_id, ca_cert_pem=auth.ca_cert_pem)
    assert ok is True and code == "ok"

    # Malformed / missing-key payloads must return (False, reason) without raising KeyError
    for hostile in (
        None,
        "not-a-dict",
        {},
        {k: v for k, v in req.items() if k != "peer_id"},
        {**req, "sas_phrase": "wrong words here one two three"},
        {**req, "ed25519_signature_b64": "AAAA"},
        {**req, "tls_pop_signature_b64": "AAAA"},
        {**req, "created_at_s": 100.0},
    ):
        valid, err = verify_pairing_request(hostile, expected_fabric_id=auth.fabric_id, ca_cert_pem=auth.ca_cert_pem)
        assert valid is False
        assert isinstance(err, str) and err
