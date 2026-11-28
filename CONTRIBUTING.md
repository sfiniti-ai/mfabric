# Contributing to MFabric

Thank you for your interest in contributing to MFabric!

## Development Setup

```bash
git clone https://github.com/sfiniti-ai/mfabric.git
cd mfabric
python -m venv .venv
# macOS / Linux:
source .venv/bin/activate
# Windows PowerShell:
# .venv\Scripts\Activate.ps1

python -m pip install -e ".[dev]"
pytest
```

## Design Principles

1. **Zero Telemetry / Zero Cloud Dependency:** MFabric must never phone home, collect analytics, or require an external account.
2. **Fail-Closed Security:** Never weaken TLS 1.3 mutual authentication, certificate fingerprint pinning, symlink checks, archive extraction bounds, or loopback CSRF/DNS-rebinding checks.
3. **Cross-Platform Parity:** All features and tests should run cleanly on Linux, macOS, and Windows under Python 3.11+.

## Pull Requests

- Add focused `pytest` coverage for new behavior or bug fixes.
- Ensure `pytest` passes with zero warnings or leftover background processes.
- By submitting a pull request, you agree that your contribution will be licensed under the repository's [MIT License](LICENSE).
