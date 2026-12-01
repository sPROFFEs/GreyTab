from contextlib import contextmanager
import asyncio
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import ssl
import threading

import httpx
import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID

from core.ai_agent import AIAgentClient, normalize_ai_agent_config
from core.ai_connection import AIAgentError, auth_headers, inspect_certificate, provider_url


@pytest.mark.asyncio
@pytest.mark.parametrize("provider,endpoint,budget_field", [
    ("openai", "", "max_completion_tokens"),
    ("openai_compatible", "http://127.0.0.1:1234/v1", "max_tokens"),
])
async def test_openai_connection_retries_token_limited_reply(provider, endpoint, budget_field):
    budgets = []

    def reply(request):
        payload = json.loads(request.content)
        budgets.append(payload[budget_field])
        assert payload["messages"] == [{"role": "user", "content": "Reply with only OK."}]
        assert payload["stream"] is False
        if budgets == [256]:
            message = {"content": None, "reasoning_content": "internal reasoning"}
            return httpx.Response(200, json={"choices": [{"message": message, "finish_reason": "length"}]})
        message = {"content": [{"type": "text", "text": "OK"}]}
        return httpx.Response(200, json={"choices": [{"message": message, "finish_reason": "stop"}]})

    client = AIAgentClient(httpx.MockTransport(reply))
    try:
        config = normalize_ai_agent_config({"provider": provider, "endpoint": endpoint, "model": "local-fixture",
                                            "auth_mode": "none"})
        status = await client.test_connection(config)
        assert status["ok"] and status["connected"] and budgets == [256, 1024]
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("message,diagnostic,attempts", [
    ({"content": " ", "reasoning": "private reasoning"}, "reasoning without a final text reply", 2),
    ({"content": None, "refusal": "private refusal"}, "refused the request", 1),
    ({"content": None, "tool_calls": [{"id": "fixture"}]}, "requested a tool call", 1),
    ({"content": None}, "empty chat message", 1),
])
async def test_openai_connection_reports_reachable_model_without_final_text(message, diagnostic, attempts):
    calls = []

    def reply(request):
        calls.append(request)
        return httpx.Response(200, json={"choices": [{"message": message, "finish_reason": "stop"}]})

    client = AIAgentClient(httpx.MockTransport(reply))
    try:
        status = await client.test_connection(normalize_ai_agent_config({"provider": "openai_compatible", "model": "qa"}))
        assert status["connected"] and not status["ok"] and len(calls) == attempts
        assert diagnostic in status["message"] and "private" not in str(status)
    finally:
        await client.close()


@pytest.mark.asyncio
@pytest.mark.parametrize("error,budget,field", [
    ({"code": "context_length_exceeded", "message": "private provider message"}, 64, "max_tokens"),
    ({"message": "request exceeds the available context size"}, 64, "max_tokens"),
    ({"param": "max_tokens", "code": "unsupported_parameter"}, 256, "max_completion_tokens"),
])
async def test_openai_probe_adapts_when_server_rejects_context_or_token_parameter(error, budget, field):
    sent = []

    def reply(request):
        sent.append(json.loads(request.content))
        if len(sent) == 1:
            return httpx.Response(400, json={"error": error})
        return httpx.Response(200, json={"choices": [{"message": {"content": "OK"}}]})

    client = AIAgentClient(httpx.MockTransport(reply))
    try:
        config = normalize_ai_agent_config({"provider": "openai_compatible", "model": "qa"})
        result = await client.test_connection(config)
        assert result["ok"] and result["attempts"] == 2
        assert sent[0]["max_tokens"] == 256 and sent[1][field] == budget
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_openai_probe_reads_event_stream_without_exposing_reasoning():
    stream = (
        b': heartbeat\r\n\r\n'
        b'data: {"choices":[{"index":0,"delta":{"reasoning":"private"},"finish_reason":null}]}\r\n\r\n'
        b'data: {"choices":[{"index":0,"delta":{"content":"O"},"finish_reason":null}]}\r\n\r\n'
        b'data: {"choices":[{"index":0,"delta":{"content":"K"},"finish_reason":"stop"}]}\r\n\r\n'
        b'data: [DONE]\r\n\r\n'
    )

    class Pieces(httpx.AsyncByteStream):
        async def __aiter__(self):
            for start in range(0, len(stream), 19):
                yield stream[start:start + 19]

    client = AIAgentClient(httpx.MockTransport(lambda _: httpx.Response(
        200, headers={"Content-Type": "text/event-stream; charset=utf-8"}, stream=Pieces())))
    try:
        result = await client.test_connection(normalize_ai_agent_config({"provider": "openai_compatible", "model": "qa"}))
        assert result["ok"] and result["streamed"] and result["attempts"] == 1
        assert "private" not in str(result)
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_connection_job_start_is_nonblocking_and_cancellation_releases_task(app_client, monkeypatch):
    client, gapi = app_client
    started, cancelled = asyncio.Event(), asyncio.Event()

    async def probe(_config, *, progress):
        progress("generating")
        started.set()
        try:
            await asyncio.Event().wait()
        finally:
            cancelled.set()

    monkeypatch.setattr(gapi.ai_agent, "test_connection", probe)
    reply = await client.post("/api/ai/test-jobs", json={"config": {"model": "qa"}})
    assert reply.status_code == 202
    await asyncio.wait_for(started.wait(), 1)
    path = f'/api/ai/test-jobs/{reply.json()["id"]}'
    assert (await client.get(path)).json() == {"state": "running", "phase": "generating"}
    assert (await client.delete(path)).json() == {"state": "cancelled"}
    await asyncio.wait_for(cancelled.wait(), 1)


def make_certificate(name, issuer=None, ca=False):
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)])
    issuer_cert, issuer_key = issuer or (None, key)
    now = datetime.now(timezone.utc)
    builder = (
        x509.CertificateBuilder().subject_name(subject).issuer_name(issuer_cert.subject if issuer_cert else subject)
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1)).not_valid_after(now + timedelta(days=1))
        .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(issuer_key.public_key()), critical=False)
    )
    if ca:
        builder = builder.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False),
                                        critical=True)
    else:
        builder = builder.add_extension(x509.SubjectAlternativeName([
            x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
        ]), critical=False)
    return builder.sign(issuer_key, hashes.SHA256()), key


@contextmanager
def tls_model_server(tmp_path, leaf):
    requests = []

    class ModelServer(BaseHTTPRequestHandler):
        def do_GET(self):
            requests.append((self.path, self.headers.get("X-Model-Key")))
            data = json.dumps({"object": "list", "data": [{"id": "qa-local"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *_):
            pass

    certificate, key = leaf
    cert_path = tmp_path / "certificate.pem"
    key_path = tmp_path / "certificate.key"
    cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                          serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert_path, key_path)
    with ThreadingHTTPServer(("127.0.0.1", 0), ModelServer) as server:
        server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": .05})
        worker.start()
        try:
            yield f"https://127.0.0.1:{server.server_port}", requests
        finally:
            server.shutdown()
            worker.join()


@pytest.mark.asyncio
@pytest.mark.parametrize("mode", ["pin", "ca"])
async def test_ai_tls_trust_is_explicit_and_scoped(tmp_path, mode):
    intermediate = make_certificate("Private intermediate", make_certificate("Private root", ca=True), ca=True)
    leaf = make_certificate("Model server", intermediate if mode == "ca" else None)
    with tls_model_server(tmp_path, leaf) as (endpoint, requests):
        cfg = normalize_ai_agent_config({"provider": "openai_compatible", "endpoint": endpoint + "/gateway/v1",
                                         "auth_mode": "header", "auth_header": "X-Model-Key", "api_key": "local-qa"})
        client = AIAgentClient()
        try:
            with pytest.raises(AIAgentError, match="TLS verification failed"):
                await client.list_models(cfg)
            assert requests == []
            if mode == "pin":
                inspection = await inspect_certificate(endpoint)
                assert inspection["fingerprint"] == leaf[0].fingerprint(hashes.SHA256()).hex()
                assert requests == []
                pem = inspection["pem"]
            else:
                pem = intermediate[0].public_bytes(serialization.Encoding.PEM).decode()
            trusted = normalize_ai_agent_config({"tls_mode": mode, "tls_pem": pem}, existing=cfg)
            assert await client.list_models(trusted) == ["qa-local"]
            assert requests == [("/gateway/v1/models", "local-qa")]
            with pytest.raises(AIAgentError, match="TLS verification failed"):
                await client.list_models({**trusted, "endpoint": endpoint.replace("127.0.0.1", "localhost")})
            changed = normalize_ai_agent_config({"endpoint": "https://127.0.0.1:1/gateway/v1"}, existing=trusted)
            assert changed["api_key"] == "" and changed["tls_mode"] == "system"
        finally:
            await client.close()


@pytest.mark.parametrize(("mode", "identity", "header", "expected"), [
    ("none", "", "", {}),
    ("bearer", "", "", {"Authorization": "Bearer token"}),
    ("basic", "user", "", {"Authorization": "Basic dXNlcjp0b2tlbg=="}),
    ("cloudflare", "client", "", {"CF-Access-Client-Id": "client", "CF-Access-Client-Secret": "token"}),
    ("header", "", "Api-Key", {"Api-Key": "token"}),
])
def test_ai_auth_modes(mode, identity, header, expected):
    cfg = normalize_ai_agent_config({"api_key": "token", "auth_mode": mode,
                                     "auth_identity": identity, "auth_header": header})
    assert auth_headers(cfg, "https://listener.example") == expected
    if expected:
        with pytest.raises(AIAgentError, match="Use HTTPS"):
            auth_headers(cfg, "http://192.0.2.1")


def test_provider_paths_preserve_prefix_port_and_query():
    assert provider_url("ollama", "https://[::1]:9443/llm/api/generate", "models") == "https://[::1]:9443/llm/api/tags"
    assert provider_url("openai_compatible", "http://localhost:1234", "generate") == "http://localhost:1234/v1/chat/completions"
    assert provider_url("openai_compatible", "https://host/llm/v1/models?api-version=test", "generate") == "https://host/llm/v1/chat/completions?api-version=test"


def test_legacy_gemini_query_credential_moves_to_provider_header():
    cfg = normalize_ai_agent_config({"provider": "gemini", "endpoint": "https://g.example/models/name?key=old",
                                     "api_key": "saved"})
    assert cfg["endpoint"] == "https://g.example/models/name"
    assert auth_headers(cfg, cfg["endpoint"]) == {"x-goog-api-key": "old"}


@pytest.mark.asyncio
async def test_discovery_probes_only_fixed_loopback_paths_and_refuses_redirects():
    requests = []

    def respond(request):
        requests.append(request)
        if request.url.port == 11434 and request.url.host == "127.0.0.1":
            return httpx.Response(200, json={"models": [{"name": "ollama-demo"}]})
        return httpx.Response(302, headers={"Location": "https://external.example/v1/models"})

    client = AIAgentClient(httpx.MockTransport(respond))
    try:
        assert await client.discover_local() == [{"provider": "ollama", "endpoint": "http://127.0.0.1:11434",
                                                  "models": ["ollama-demo"]}]
        assert len(requests) == 8 and all(request.url.host in {"127.0.0.1", "::1"} for request in requests)
        assert all("authorization" not in request.headers for request in requests)
    finally:
        await client.close()


@pytest.mark.asyncio
async def test_ai_connection_config_reuses_secret_only_on_same_origin_and_masks_it(app_client):
    client, _ = app_client
    local = {"provider": "openai_compatible", "endpoint": "https://model.example/v1", "auth_mode": "bearer",
             "api_key": "fixture-secret"}
    response = await client.post("/api/config", json={"ai_agent": local})
    assert response.status_code == 200 and "fixture-secret" not in response.text
    same = await client.post("/api/config", json={"ai_agent": {"endpoint": "https://model.example/other/v1"}})
    assert same.json()["changes"]["ai_agent"]["api_key_set"]
    changed = await client.post("/api/config", json={"ai_agent": {"endpoint": "https://model.example:9443/v1"}})
    assert not changed.json()["changes"]["ai_agent"]["api_key_set"]
    rejected = await client.post("/api/ai/discover", headers={"Origin": "https://example.org"})
    assert rejected.status_code == 403
