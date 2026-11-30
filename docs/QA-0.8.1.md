# GreyTab 0.8.1 validation

GreyTab targets Linux x86_64 and ARM64 with Chromium 156.0.8078.79, Python 3.13.18 and uv 0.13.9. Ubuntu 24.04 native validation runs the packaged installer, staged updater and both Chromium suites. The release workflow repeats the checks with the public installer. [GitHub Actions](https://github.com/sPROFFEs/GreyTab/actions/workflows/ci.yml)

- Backend tests check the request budget, reasoning-only, refusal, tool-only and empty replies. The pinned Chromium suite tests retry recovery and the output-limit warning over a verified HTTPS endpoint.
- The retry applies to the short connection test. A model still needs to return final text for GreyTab to report a successful generation. [AI connection guide](USAGE.md#settings-and-ai)
