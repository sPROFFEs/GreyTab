# GreyTab 0.9.0 validation

The release targets Linux x86_64 and ARM64 with Chromium 156.0.8078.79, Python 3.13.18 and uv 0.13.9. Native Ubuntu 24.04 jobs run both Chromium suites, verify archive checksums, and exercise a clean install, reinstall and a staged update. The release workflow repeats this with the versioned public installer. [GitHub Actions](https://github.com/sPROFFEs/GreyTab/actions/workflows/ci.yml)

- Python and Node tests cover API origin restrictions, HTTP message preservation, bounded History rendering, and compatibility with model endpoints that use a smaller context, reject an output parameter or return chat events.
- The pinned Chromium suites use local fixtures. They check model authentication and certificate trust, cancellation, draft preservation, and all twelve views at 320, 380, 768 and 1440 pixels. Proxy coverage includes marking a single response, undoing the mark, reloading the interface and distinguishing two requests to the same URL.
- The packaged install test checks version alignment, terminal-free desktop launch, backend shutdown, stale Python bytecode removal, and preservation of the session and browser profile across an update.

Model connection coverage uses synthetic HTTPS and OpenAI-compatible endpoints. The tested provider behaviors and [documented extension limits](EXTENSIONS.md) apply to this release.
