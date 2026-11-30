# GreyTab 0.8.0 validation

GreyTab targets Linux x86_64 and ARM64 with Chromium 156.0.8078.79, Python 3.13.18 and uv 0.13.9. The Ubuntu 24.04 workflow tests both architectures with the packaged installer and both Chromium suites. The release workflow repeats the checks with the public installer. [GitHub Actions](https://github.com/sPROFFEs/GreyTab/actions/workflows/ci.yml)

- Backend fixtures exercise loopback discovery, authentication modes and scopes, and real TLS handshakes for self-signed and privately issued certificates. The Chromium suite exercises the fingerprint flow and a model connection with a custom request header. It captures the expanded settings and certificate controls at 320, 380 and 1440 pixels.
- The published installer uses the existing pinned runtime and preserves sessions and the browser profile in the packaged update test.
- Discovery uses loopback and a fixed list of model API ports. Private intermediate PEM certificates are supplied through Settings. Authenticated provider requests outside loopback use HTTPS. Provider accounts and live cloud model availability depend on the user's configuration. [AI connection guide](USAGE.md#settings-and-ai)
