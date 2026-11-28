# Security Policy

## Supported Versions

| Version | Supported |
|---|---|
| `0.3.x` | Yes |
| `< 0.3.0` | No |

## Security Architecture Summary

1. **Zero-Keyfile SAS Pairing (`mfabric.pairing_request.v3`):**
   - Helpers generate fresh ECDSA `SECP256R1` (TLS) and `Ed25519` (attestation) keypairs locally; private keys never leave the device.
   - A 6-word Short Authentication String (SAS) is derived via `HKDF-SHA256` over the Fabric ID, Host Root CA certificate SHA-256, Helper TLS public key SHA-256, Helper Ed25519 public key, and a single-use challenge nonce.
   - Pairing requests carry dual proof-of-possession signatures (Ed25519 + ECDSA P-256) and require explicit human approval on the Host before an X.509 leaf certificate is issued.
2. **Mutual TLS 1.3 (`mTLS`) Transport & Lateral-Movement Prevention:**
   - Helper servers enforce `TLSv1.3` minimum, `ssl.CERT_REQUIRED`, CA signature verification, and require the client certificate to carry `urn:mfabric:host:<fabric_id>` in its X.509 URI SAN—blocking sibling peer certificates from querying other helpers.
   - The Host client pins every approved helper's exact X.509 SHA-256 fingerprint and `urn:mfabric:peer:<peer_id>` URI SAN on every connection.
3. **Loopback Control & `/v1` Surface Hardening:**
   - Loopback endpoints validate `Host` headers (mitigating DNS rebinding), reject foreign/null browser `Origin` headers (mitigating cross-origin CSRF), and require `Content-Type: application/json` on `POST`.
   - Local secret storage (`~/.mfabric/v3/secrets` or `%LOCALAPPDATA%\mfabric\v3\secrets`) rejects symlinks, writes atomically with `0600` permissions, and never passes API keys on child process command lines (`--api-key-file`).

## Deployment Boundaries

- MFabric is designed for **private LANs (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`) and private mesh interfaces (`100.64.0.0/10`)**. Never expose ports `8788`, `8789`, or `8935` directly to the public Internet.

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities. Report suspected vulnerabilities privately to **security@sfiniti.ai** (or **mani@sfiniti.ai**) with reproduction steps and affected version details. We aim to acknowledge reports within 48 hours.
