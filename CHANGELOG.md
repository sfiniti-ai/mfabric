# Changelog

All notable changes to `mfabric` are documented in this file.

## [0.3.0] - 2026-11-28

### Added
- **Zero-Keyfile 6-Word SAS Pairing & Automatic Mutual TLS 1.3:** Built-in ECDSA P-256 Fabric Root CA, dual proof-of-possession pairing requests, pinned X.509 leaf certificates, and automatic DHCP endpoint healing verified by leaf certificate pinning.
- **OpenAI `/v1` Mesh Router (`127.0.0.1:8788/v1`):** Supports `/v1/models`, `/v1/chat/completions`, `/v1/completions`, and `/v1/embeddings` with multi-turn conversations, real-time SSE `stream: true`, `tools` / `tool_choice`, `reasoning_content`, and end-to-end TCP client-disconnect cancellation.
- **Universal Loopback Runtime Discovery:** Wraps local `127.0.0.1` Ollama, LM Studio, vLLM / OpenAI servers, and optional SHA-256-verified official `ggml-org/llama.cpp` (`llama-server`) releases without exposing unauthenticated model ports to the network.
- **Presence, Battery, VRAM & Speed-Aware Routing:** Virtual targets (`auto`, `fast`), model IDs, and pinned `@peer/model` selectors with automatic pre-first-token failover.
- **Dual-Signed Content-Free Execution Receipts (`mfabric.receipt.v3`):** Ed25519 helper attestations counter-signed by the host and verifiable offline via `mfab receipts verify`.
- **Cross-Platform CLI (`mfab` / `mfabric`) & Minimalist Web Console:** Commands for `up`, `join` (with mDNS discovery, multi-host selection, and `--no-discovery`), `pending`, `approve`, `revoke`, `peers`, `status`, `models`, `chat`, `receipts`, `install-llama`, `service`, `doctor`, and `down`.
