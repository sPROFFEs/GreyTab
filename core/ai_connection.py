"""Endpoint, authentication and TLS settings for AI providers."""

import asyncio
import base64
import hashlib
import ipaddress
import re
import ssl
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

import httpx
from cryptography import x509


class AIAgentError(Exception):
    """A provider connection or configuration error safe to show in the UI."""

    def __init__(self, message, *, kind="configuration", upstream_status=None, rejected_parameter=None):
        super().__init__(message)
        self.kind = kind
        self.upstream_status = upstream_status
        self.rejected_parameter = rejected_parameter


DEFAULT_ENDPOINTS = {
    "openai": "https://api.openai.com/v1/chat/completions",
    "openai_compatible": "http://127.0.0.1:1234/v1",
    "anthropic": "https://api.anthropic.com/v1/messages",
    "gemini": "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent",
    "ollama": "http://127.0.0.1:11434",
}
AUTH_MODES = {"auto", "none", "bearer", "basic", "header", "cloudflare"}
SECRET_QUERY = {"api_key", "apikey", "api-key", "key", "token", "access_token", "password", "client_secret", "signature"}
HEADER_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,79}")
RESERVED_HEADERS = {"accept", "accept-encoding", "connection", "content-length", "content-type", "cookie",
                    "forwarded", "host", "keep-alive", "te", "trailer", "transfer-encoding", "upgrade"}
CERTIFICATE = re.compile(r"-----BEGIN CERTIFICATE-----\s+[\sA-Za-z0-9+/=]+-----END CERTIFICATE-----")
MAX_PEM = 64 * 1024


def endpoint_url(provider, endpoint=""):
    value = endpoint or DEFAULT_ENDPOINTS.get(provider, "")
    if not value:
        raise AIAgentError("Enter an endpoint URL.")
    if len(value) > 2048 or any(ord(char) <= 32 or ord(char) == 127 for char in value) or "\\" in value:
        raise AIAgentError("Enter a valid HTTP or HTTPS endpoint URL.")
    if "://" not in value:
        value = "http://" + value
        try:
            if not loopback(urlsplit(value).hostname):
                raise AIAgentError("Include http:// or https:// for non-loopback endpoints.")
        except ValueError as exc:
            raise AIAgentError("Enter a valid HTTP or HTTPS endpoint URL.") from exc
    try:
        parts = urlsplit(value)
        if (parts.scheme not in {"http", "https"} or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.fragment or parts.port == 0):
            raise ValueError()
        if any(k.lower() in SECRET_QUERY for k, _ in parse_qsl(parts.query)):
            raise AIAgentError("Enter credentials in Authentication instead of the endpoint URL.")
        httpx.URL(value)
    except (ValueError, httpx.InvalidURL) as exc:
        raise AIAgentError("Use an HTTP or HTTPS endpoint without embedded credentials or fragments.") from exc
    return value


def public_endpoint(endpoint):
    """Keep legacy URL credentials out of local API responses."""
    try:
        parts = urlsplit(endpoint)
        query = [(k, v) for k, v in parse_qsl(parts.query) if k.lower() not in SECRET_QUERY]
        return urlunsplit(parts._replace(netloc=parts.netloc.rsplit("@", 1)[-1], query=urlencode(query)))
    except ValueError:
        return ""


def legacy_gemini_credential(endpoint):
    try:
        parts = urlsplit(endpoint)
        if parts.scheme == "https" and parts.username is None and parts.password is None:
            return next((value for name, value in parse_qsl(parts.query) if name == "key"), "")
    except ValueError:
        pass
    return ""


def loopback(host):
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def origin(url):
    parts = urlsplit(url)
    host = httpx.URL(url).raw_host.decode("ascii").lower()
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return (parts.scheme, host, port)


def provider_url(provider, endpoint, operation, model=""):
    base = endpoint_url(provider, endpoint)
    url = urlsplit(base)
    path = url.path.rstrip("/")
    if provider in {"openai", "openai_compatible"}:
        if path.endswith("/chat/completions"):
            path = path[:-len("/chat/completions")]
        elif path.endswith("/models"):
            path = path[:-len("/models")]
        elif not path or provider == "openai_compatible" and not path.endswith("/v1"):
            path += "/v1"
        elif provider == "openai" and endpoint and not path.endswith("/v1") and operation == "generate":
            return base
        path += "/models" if operation == "models" else "/chat/completions"
    elif provider == "ollama":
        for suffix in ("/api/generate", "/api/tags", "/api"):
            if path.endswith(suffix):
                path = path[:-len(suffix)]
                break
        path += "/api/tags" if operation == "models" else "/api/generate"
    elif provider == "gemini":
        from urllib.parse import quote
        path = path.replace("{model}", quote(model, safe=""))
    return urlunsplit(url._replace(path=path))


def auth_headers(cfg, url):
    mode, provider = cfg["auth_mode"], cfg["provider"]
    key, identity = cfg["api_key"], cfg["auth_identity"]
    if mode == "auto":
        if provider == "ollama" or not key and provider in {"custom", "openai_compatible"}:
            return {}
        if provider in {"anthropic", "gemini"}:
            header = "x-api-key" if provider == "anthropic" else "x-goog-api-key"
        else:
            header = "Authorization"
        value = "Bearer " + key if header == "Authorization" else key
    elif mode == "none":
        return {}
    elif mode == "basic":
        if not identity or ":" in identity:
            raise AIAgentError("Enter a Basic username without a colon.")
        encoded = base64.b64encode(f"{identity}:{key}".encode("utf-8")).decode("ascii")
        return checked_headers({"Authorization": "Basic " + encoded}, key, url)
    elif mode == "cloudflare":
        if not identity:
            raise AIAgentError("Enter the Cloudflare Access service token client ID.")
        return checked_headers({"CF-Access-Client-Id": identity, "CF-Access-Client-Secret": key}, key, url)
    elif mode == "header":
        header, value = cfg["auth_header"], key
        if not HEADER_NAME.fullmatch(header) or header.lower() in RESERVED_HEADERS or header.lower().startswith(("proxy-", "x-forwarded-")):
            raise AIAgentError("Enter an authentication header name, such as X-API-Key.")
    else:
        header, value = "Authorization", "Bearer " + key
    return checked_headers({header: value}, key, url)


def checked_headers(headers, secret, url):
    if not secret:
        raise AIAgentError("Enter a credential for the selected authentication mode.")
    if urlsplit(url).scheme == "http" and not loopback(urlsplit(url).hostname):
        raise AIAgentError("Use HTTPS to send credentials to a non-loopback endpoint.")
    if any(not value.isascii() or any(ord(char) < 32 or ord(char) == 127 for char in value)
           for value in headers.values()):
        raise AIAgentError("Authentication headers must contain printable ASCII characters.")
    return headers


def certificates(pem, single=False):
    if not isinstance(pem, str) or not pem or len(pem) > MAX_PEM:
        raise AIAgentError("Enter a PEM certificate bundle of up to 64 KiB.")
    blocks = CERTIFICATE.findall(pem)
    if not blocks or len(blocks) > 16 or CERTIFICATE.sub("", pem).strip() or single and len(blocks) != 1:
        raise AIAgentError("Enter public PEM certificates only.")
    try:
        return x509.load_pem_x509_certificates(pem.encode("ascii"))
    except (ValueError, UnicodeError) as exc:
        raise AIAgentError("The PEM certificate could not be read.") from exc


def tls_context(mode, pem):
    certificates(pem, single=mode == "pin")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT) if mode == "pin" else ssl.create_default_context()
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    try:
        context.load_verify_locations(cadata=pem)
    except ssl.SSLError as exc:
        raise AIAgentError("The PEM certificate could not be loaded for TLS.") from exc
    return context


async def inspect_certificate(endpoint):
    url = endpoint_url("custom", endpoint)
    scheme, host, port = origin(url)
    if scheme != "https":
        raise AIAgentError("Certificate inspection requires an HTTPS endpoint.")
    inspect_context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    inspect_context.check_hostname = False
    inspect_context.verify_mode = ssl.CERT_NONE

    async def handshake(context):
        _, writer = await asyncio.open_connection(host, port, ssl=context, server_hostname=host)
        try:
            return writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
        finally:
            writer.close()

    try:
        async with asyncio.timeout(8):
            der = await handshake(inspect_context)
            pem = ssl.DER_cert_to_PEM_cert(der)
            verified = await handshake(tls_context("pin", pem))
        if verified != der:
            raise AIAgentError("The endpoint presented different certificates. Inspect it again.")
    except ssl.SSLCertVerificationError as exc:
        raise AIAgentError("The certificate is expired, does not match the endpoint hostname, or is invalid for TLS.") from exc
    except (OSError, TimeoutError) as exc:
        raise AIAgentError("Could not retrieve the HTTPS certificate from that endpoint.") from exc
    cert = x509.load_der_x509_certificate(der)
    return {"pem": pem, "fingerprint": hashlib.sha256(der).hexdigest(), "expires": cert.not_valid_after_utc.isoformat()}
