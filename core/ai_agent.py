"""
GreyTab - AI agent integration helpers.
Provider-agnostic wrappers for LLM connection tests and finding verification.
"""

from __future__ import annotations

import asyncio
import json
import re
import ssl
import time
from typing import Any, Dict, List, Optional

import httpx
from cryptography.hazmat.primitives import hashes

from core.ai_connection import (
    AIAgentError, AUTH_MODES, auth_headers, certificates, endpoint_url,
    legacy_gemini_credential, origin, provider_url, public_endpoint, tls_context,
)
from core.ai_diagnostics import read_chat_events

SUPPORTED_PROVIDERS = {"openai", "openai_compatible", "anthropic", "gemini", "ollama", "custom"}
DEFAULT_PROVIDER = "ollama"


def default_ai_agent_config() -> Dict[str, Any]:
    """Return default AI integration configuration."""
    return {
        "enabled": False,
        "provider": DEFAULT_PROVIDER,
        "endpoint": "",
        "model": "",
        "api_key": "",
        "auth_mode": "auto",
        "auth_header": "",
        "auth_identity": "",
        "tls_mode": "system",
        "tls_pem": "",
        "verify_findings": True,
        "timeout_seconds": 20,
        "connection_test_max_tokens": 1024,
        "temperature": 0.1,
        "review_scope": "ambiguous_or_high",
        "max_reviews_per_scan": 20,
        "cache_enabled": True,
    }


def normalize_ai_agent_config(raw: Optional[Dict[str, Any]], existing: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Normalize and merge AI settings from partial payloads."""
    base = default_ai_agent_config()
    if isinstance(existing, dict):
        base.update({k: existing.get(k) for k in base.keys() if k in existing})

    src = raw if isinstance(raw, dict) else {}

    provider = str(src.get("provider", base["provider"]) or base["provider"]).strip().lower()
    if provider not in SUPPORTED_PROVIDERS:
        provider = DEFAULT_PROVIDER

    endpoint = str(src.get("endpoint", base.get("endpoint", "")) or "").strip()
    model = str(src.get("model", base.get("model", "")) or "").strip()
    if len(model) > 256 or model and not model.isprintable():
        raise AIAgentError("Enter a model ID of up to 256 printable characters.")
    legacy_key = legacy_gemini_credential(endpoint) if existing is None and provider == "gemini" else ""
    if legacy_key:
        endpoint = public_endpoint(endpoint)
    auth_mode = src.get("auth_mode", base["auth_mode"])
    if not isinstance(auth_mode, str) or auth_mode not in AUTH_MODES:
        auth_mode = "auto"
    auth_header = str(src.get("auth_header", base["auth_header"]) or "").strip()
    auth_identity = str(src.get("auth_identity", base["auth_identity"]) or "").strip()
    if len(auth_header) > 80 or len(auth_identity) > 512:
        raise AIAgentError("The authentication name is too long.")

    def endpoint_origin(kind, address):
        try:
            return origin(endpoint_url(kind, address))
        except AIAgentError:
            return None

    current_origin = endpoint_origin(provider, endpoint)
    saved_origin = endpoint_origin(base["provider"], base["endpoint"])
    same_origin = current_origin is not None and current_origin == saved_origin
    same_auth = (provider == base["provider"] and auth_mode == base["auth_mode"]
                 and auth_header.lower() == base["auth_header"].lower() and auth_identity == base["auth_identity"])

    clear_api_key = bool(src.get("clear_api_key", False))
    incoming_key = legacy_key or src.get("api_key", None)
    if clear_api_key:
        api_key = ""
    elif isinstance(incoming_key, str) and incoming_key.strip():
        api_key = incoming_key if auth_mode == "basic" else incoming_key.strip()
    elif same_auth and (same_origin or endpoint == base["endpoint"]):
        api_key = str(base.get("api_key", "") or "")
    else:
        api_key = ""
    if len(api_key) > 8192:
        raise AIAgentError("The authentication secret is too long.")

    tls_mode = src.get("tls_mode", base["tls_mode"])
    if tls_mode not in ("system", "ca", "pin") or src.get("clear_tls_trust"):
        tls_mode = "system"
    pem = src.get("tls_pem") or (base["tls_pem"] if same_origin and tls_mode == base["tls_mode"] else "")
    if tls_mode == "system" or not pem:
        tls_mode, pem = "system", ""
    else:
        if not current_origin or current_origin[0] != "https":
            raise AIAgentError("Custom certificate trust requires an HTTPS endpoint.")
        certificates(pem, single=tls_mode == "pin")

    timeout_seconds = src.get("timeout_seconds", base.get("timeout_seconds", 20))
    try:
        timeout_seconds = int(timeout_seconds)
    except (TypeError, ValueError, OverflowError):
        timeout_seconds = 20
    timeout_seconds = max(5, min(timeout_seconds, 120))
    try:
        test_tokens = int(src.get("connection_test_max_tokens", base["connection_test_max_tokens"]))
    except (TypeError, ValueError, OverflowError):
        test_tokens = 1024
    test_tokens = max(256, min(test_tokens, 8192))

    temperature = src.get("temperature", base.get("temperature", 0.1))
    try:
        temperature = float(temperature)
    except (TypeError, ValueError):
        temperature = 0.1
    temperature = max(0.0, min(temperature, 1.0))

    enabled = bool(src.get("enabled", base.get("enabled", False)))
    verify_findings = bool(src.get("verify_findings", base.get("verify_findings", True)))
    review_scope = str(src.get("review_scope", base.get("review_scope", "ambiguous_or_high")) or "ambiguous_or_high").strip().lower()
    if review_scope not in {"all", "ambiguous_or_high", "high_only"}:
        review_scope = "ambiguous_or_high"

    max_reviews_per_scan = src.get("max_reviews_per_scan", base.get("max_reviews_per_scan", 20))
    try:
        max_reviews_per_scan = int(max_reviews_per_scan)
    except (TypeError, ValueError):
        max_reviews_per_scan = 20
    max_reviews_per_scan = max(0, min(max_reviews_per_scan, 200))

    cache_enabled = bool(src.get("cache_enabled", base.get("cache_enabled", True)))

    return {
        "enabled": enabled,
        "provider": provider,
        "endpoint": endpoint,
        "model": model,
        "api_key": api_key,
        "auth_mode": auth_mode,
        "auth_header": auth_header,
        "auth_identity": auth_identity,
        "tls_mode": tls_mode,
        "tls_pem": pem,
        "verify_findings": verify_findings,
        "timeout_seconds": timeout_seconds,
        "connection_test_max_tokens": test_tokens,
        "temperature": temperature,
        "review_scope": review_scope,
        "max_reviews_per_scan": max_reviews_per_scan,
        "cache_enabled": cache_enabled,
    }


def mask_ai_agent_config(raw: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Return a safe-to-send config object for UI (without raw API key)."""
    cfg = normalize_ai_agent_config(raw)
    key = cfg.get("api_key") or ""
    masked = cfg.copy()
    masked["api_key"] = ""
    masked["api_key_set"] = bool(key)
    masked["api_key_hint"] = "***" if key else ""
    masked["endpoint"] = public_endpoint(cfg["endpoint"])
    masked["tls_pem"] = ""
    masked["tls_configured"] = bool(cfg["tls_pem"])
    if cfg["tls_mode"] == "pin":
        masked["tls_fingerprint"] = certificates(cfg["tls_pem"], single=True)[0].fingerprint(hashes.SHA256()).hex()
    return masked


class OpenAITextUnavailable(AIAgentError):
    """A completion was received without a final text reply."""

    def __init__(self, message: str, *, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable


class AIAgentClient:
    """Thin wrapper around provider-specific chat/generation APIs."""

    SYSTEM_PROMPT = (
        "You are a senior web security analyst. "
        "Classify whether a scanner finding is likely real or false positive. "
        "Do not claim deterministic confirmation. "
        "Only triage ambiguity and propose next technical tests. "
        "You must output JSON only."
    )

    def __init__(self, transport=None):
        self._transport = transport
        self._http = httpx.AsyncClient(verify=ssl.create_default_context(), trust_env=False,
                                       follow_redirects=False, transport=transport)

    async def close(self):
        await self._http.aclose()

    async def test_connection(self, cfg: Dict[str, Any], *, progress=lambda _: None) -> Dict[str, Any]:
        """Execute a cheap prompt against the provider to validate connectivity and credentials."""
        prompt = (
            "Return strict JSON only: "
            '{"status":"ok","provider":"<provider>","message":"connected"}'
        )
        started = time.perf_counter()
        if not cfg["model"] and cfg["provider"] in {"ollama", "openai_compatible"}:
            progress("catalog")
            models = await self.list_models(cfg)
            if not models:
                raise AIAgentError("The endpoint did not list any models. Enter a model name or install one on the server.")
            cfg = {**cfg, "model": models[0]}
        progress("generating")
        if cfg["provider"] in {"openai", "openai_compatible"}:
            return await self._test_openai_connection(cfg, started, progress)
        content = await self._invoke_provider(cfg, prompt, max_tokens=90)
        elapsed_ms = int((time.perf_counter() - started) * 1000)

        non_json = not bool(_extract_json_obj(content))
        return {
            "ok": bool(content.strip()),
            "latency_ms": elapsed_ms,
            "provider": cfg["provider"],
            "model": cfg["model"],
            "non_json_output": non_json,
            "message": "The model replied in plain text." if non_json else "The model replied.",
        }

    async def _test_openai_connection(self, cfg, started, progress):
        endpoint = provider_url(cfg["provider"], cfg["endpoint"], "generate")
        model = cfg["model"] or "gpt-4o-mini"
        token_field = "max_completion_tokens" if origin(endpoint) == ("https", "api.openai.com", 443) else "max_tokens"
        payload = {"model": model, "stream": False,
                   "messages": [{"role": "user", "content": "Reply with only OK."}]}
        maximum = cfg["connection_test_max_tokens"]
        budget, attempts, changed_field = 256, 0, False
        context_limited = False
        first_warning = None
        streamed = False

        def result(ok, message):
            return {"ok": ok, "connected": True, "provider": cfg["provider"], "model": model,
                    "latency_ms": int((time.perf_counter() - started) * 1000), "attempts": attempts,
                    "token_budget": budget, "streamed": streamed, "message": message}

        while True:
            try:
                remaining = cfg["timeout_seconds"] - (time.perf_counter() - started)
                if remaining <= 0:
                    raise AIAgentError("The AI connection test timed out.", kind="timeout")
                attempts += 1
                data = await self._request_json("POST", endpoint, cfg, {**payload, token_field: budget},
                                                timeout_s=remaining, chat_events=True)
                streamed = data["streamed"]
                content = _extract_openai_text(data)
            except OpenAITextUnavailable as error:
                if error.retryable and not context_limited and budget < maximum:
                    first_warning = str(error)
                    budget = maximum
                    progress("retrying")
                    continue
                return result(False, str(error))
            except AIAgentError as error:
                if error.kind == "context" and budget == 256 and not context_limited:
                    context_limited = True
                    budget = 64
                    progress("retrying")
                    continue
                if error.rejected_parameter == token_field and not changed_field:
                    changed_field = True
                    token_field = "max_tokens" if token_field == "max_completion_tokens" else "max_completion_tokens"
                    progress("retrying")
                    continue
                if first_warning:
                    return result(False, f"{first_warning} Retry: {error}")
                raise
            return {**result(True, "The model replied."), "non_json_output": not bool(_extract_json_obj(content))}

    async def list_models(self, cfg: Dict[str, Any]) -> list[str]:
        provider = cfg["provider"]
        if provider not in {"openai", "openai_compatible", "ollama"}:
            raise AIAgentError("Model discovery is available for Ollama and OpenAI-compatible APIs.")
        url = provider_url(provider, cfg["endpoint"], "models")
        data = await self._request_json("GET", url, cfg)
        field, key = ("models", "name") if provider == "ollama" else ("data", "id")
        items = data.get(field)
        if not isinstance(items, list) or provider != "ollama" and not items and data.get("object") != "list":
            raise AIAgentError("The endpoint did not return a compatible model catalog.")
        names = (item.get(key) for item in items if isinstance(item, dict))
        return sorted({name for name in names if isinstance(name, str) and name.isprintable() and 0 < len(name) <= 256})[:100]

    async def discover_local(self):
        async def probe(provider, endpoint):
            cfg = {**default_ai_agent_config(), "provider": provider, "endpoint": endpoint,
                   "timeout_seconds": 1.5, "auth_mode": "none"}
            try:
                models = await self.list_models(cfg)
            except AIAgentError:
                return None
            return {"provider": provider, "endpoint": endpoint, "models": models}

        found = await asyncio.gather(*(probe(provider, f"http://{host}:{port}")
                                      for host in ("127.0.0.1", "[::1]")
                                      for provider, port in (("ollama", 11434), ("openai_compatible", 1234),
                                                             ("openai_compatible", 8000), ("openai_compatible", 8080))))
        return [result for result in found if result is not None]

    async def analyze_finding(self, cfg: Dict[str, Any], finding: Dict[str, Any]) -> Dict[str, Any]:
        """Ask the model to triage a scanner finding and return a normalized verdict."""
        prompt = self._build_finding_prompt(finding)
        content = await self._invoke_provider(cfg, prompt, max_tokens=380)

        parsed = _extract_json_obj(content)
        if not parsed:
            return {
                "provider": cfg.get("provider", ""),
                "model": cfg.get("model", ""),
                "verdict": "needs_manual_review",
                "confidence": 0.35,
                "reasoning": "Provider did not return JSON in the expected format.",
                "follow_up_tests": ["Manual review required."],
            }

        verdict = str(parsed.get("verdict", "needs_manual_review")).strip().lower()
        if verdict not in {"confirmed", "likely_false_positive", "needs_manual_review"}:
            verdict = "needs_manual_review"

        confidence = parsed.get("confidence", 0.5)
        try:
            confidence = float(confidence)
        except (TypeError, ValueError):
            confidence = 0.5
        confidence = max(0.0, min(confidence, 1.0))

        reasoning = str(parsed.get("reasoning", "No reasoning provided.") or "No reasoning provided.").strip()
        if len(reasoning) > 1200:
            reasoning = reasoning[:1200]

        follow_up_tests = parsed.get("follow_up_tests")
        if not isinstance(follow_up_tests, list):
            follow_up_tests = []
        cleaned_followups: List[str] = []
        for item in follow_up_tests[:6]:
            text = str(item or "").strip()
            if text:
                cleaned_followups.append(text[:220])

        return {
            "provider": cfg.get("provider", ""),
            "model": cfg.get("model", ""),
            "verdict": verdict,
            "confidence": confidence,
            "reasoning": reasoning,
            "follow_up_tests": cleaned_followups,
        }

    async def explain_request(self, cfg: Dict[str, Any], request_raw: str, response_raw: str = "") -> Dict[str, Any]:
        """Ask the model for a plain-English explanation of an HTTP request."""
        prompt = (
            "You are explaining an HTTP exchange to a security tester. "
            "Be concise (under 200 words). Cover: the purpose of the endpoint, "
            "interesting parameters, auth signals, and any obvious risks worth probing.\n\n"
            f"Request:\n{request_raw[:4000]}\n\nResponse:\n{response_raw[:3000]}\n"
        )
        text = await self._invoke_provider(cfg, prompt, max_tokens=400)
        return {"text": (text or "").strip()[:4000]}

    async def suggest_payloads(self, cfg: Dict[str, Any], parameter: str, context: str = "",
                                vuln_class: str = "xss") -> Dict[str, Any]:
        """Ask the model for a short payload list tailored to the parameter / context."""
        prompt = (
            f"Suggest exactly 12 fuzzing payloads for the parameter '{parameter}' "
            f"targeting class '{vuln_class}'. Context: {context[:1200]}\n"
            "Return ONLY a JSON array of strings. No commentary, no markdown fences."
        )
        text = await self._invoke_provider(cfg, prompt, max_tokens=500)
        payloads: List[str] = []
        try:
            data = json.loads(text)
            if isinstance(data, list):
                for item in data[:32]:
                    s = str(item)
                    if s:
                        payloads.append(s[:500])
        except Exception:
            # Fallback: split on newlines
            for line in (text or "").splitlines():
                s = line.strip().lstrip("-").lstrip("*").strip().strip(",").strip('"')
                if s:
                    payloads.append(s[:500])
        return {"payloads": payloads[:32]}

    async def explain_diff(self, cfg: Dict[str, Any], left: str, right: str) -> Dict[str, Any]:
        """Plain-English explanation of differences between two HTTP responses."""
        prompt = (
            "Two HTTP responses are below. Summarise the meaningful differences in under 150 words: "
            "status code, header changes, body content shifts (e.g. error to success), "
            "and any indication of vulnerability or behavioural change.\n\n"
            f"RESPONSE A:\n{left[:3500]}\n\nRESPONSE B:\n{right[:3500]}\n"
        )
        text = await self._invoke_provider(cfg, prompt, max_tokens=400)
        return {"text": (text or "").strip()[:4000]}

    def _build_finding_prompt(self, finding: Dict[str, Any]) -> str:
        url = str(finding.get("url", ""))[:500]
        vuln_type = str(finding.get("vuln_type", ""))[:80]
        severity = str(finding.get("severity", ""))[:32]
        parameter = str(finding.get("parameter", ""))[:120]
        payload = str(finding.get("payload", ""))[:500]
        evidence = str(finding.get("evidence", ""))[:1800]
        request_raw = str(finding.get("request_raw", ""))[:2500]
        response_raw = str(finding.get("response_raw", ""))[:3500]
        feedback_hint = finding.get("feedback_hint")
        feedback_text = ""
        if isinstance(feedback_hint, dict):
            tp = int(feedback_hint.get("true_positive", 0) or 0)
            fp = int(feedback_hint.get("false_positive", 0) or 0)
            feedback_text = f"Historical analyst feedback for similar fingerprint: TP={tp}, FP={fp}."

        return (
            "Analyze this web security scanner finding.\n"
            "Goal: reduce false positives while avoiding missed true positives.\n\n"
            "Finding JSON:\n"
            f"{json.dumps({'url': url, 'vuln_type': vuln_type, 'severity': severity, 'parameter': parameter, 'payload': payload, 'evidence': evidence}, ensure_ascii=True)}\n\n"
            f"{feedback_text}\n\n"
            "Request excerpt:\n"
            f"{request_raw}\n\n"
            "Response excerpt:\n"
            f"{response_raw}\n\n"
            "Important: do not label a finding as technically confirmed. "
            "Use 'confirmed' only as 'likely valid' confidence signal for triage.\n\n"
            "Return strict JSON only with this exact schema:\n"
            '{"verdict":"confirmed|likely_false_positive|needs_manual_review","confidence":0.0,"reasoning":"short rationale","follow_up_tests":["step 1","step 2"]}'
        )

    async def _invoke_provider(self, cfg: Dict[str, Any], prompt: str, max_tokens: int = 300) -> str:
        provider = str(cfg.get("provider", "") or "").lower()
        timeout_s = float(cfg.get("timeout_seconds", 20) or 20)

        if provider not in SUPPORTED_PROVIDERS:
            raise AIAgentError(f"Unsupported provider: {provider}")

        if provider in {"openai", "openai_compatible"}:
            return await self._call_openai(cfg, prompt, max_tokens=max_tokens, timeout_s=timeout_s)
        if provider == "anthropic":
            return await self._call_anthropic(cfg, prompt, max_tokens=max_tokens, timeout_s=timeout_s)
        if provider == "gemini":
            return await self._call_gemini(cfg, prompt, timeout_s=timeout_s)
        if provider == "ollama":
            return await self._call_ollama(cfg, prompt, timeout_s=timeout_s)
        return await self._call_custom(cfg, prompt, timeout_s=timeout_s)

    async def _call_openai(self, cfg: Dict[str, Any], prompt: str, max_tokens: int, timeout_s: float) -> str:
        endpoint = provider_url(cfg["provider"], cfg["endpoint"], "generate")
        model = cfg["model"] or ("gpt-4o-mini" if cfg["provider"] == "openai" else "")
        if not model:
            raise AIAgentError("Choose a model from the catalog or enter its name.")
        payload = {
            "model": model,
            "temperature": float(cfg["temperature"]),
            "max_tokens": max_tokens,
            "messages": [
                {"role": "system", "content": self.SYSTEM_PROMPT},
                {"role": "user", "content": prompt},
            ],
        }
        data = await self._request_json("POST", endpoint, cfg, payload, timeout_s)
        return _extract_openai_text(data)

    async def _call_anthropic(self, cfg: Dict[str, Any], prompt: str, max_tokens: int, timeout_s: float) -> str:
        endpoint = provider_url("anthropic", cfg["endpoint"], "generate")
        model = cfg["model"] or "claude-3-5-sonnet-latest"
        payload = {
            "model": model,
            "max_tokens": max_tokens,
            "temperature": float(cfg["temperature"]),
            "system": self.SYSTEM_PROMPT,
            "messages": [{"role": "user", "content": prompt}],
        }
        data = await self._request_json("POST", endpoint, cfg, payload, timeout_s,
                                        headers={"anthropic-version": "2023-06-01"})
        return _extract_anthropic_text(data)

    async def _call_gemini(self, cfg: Dict[str, Any], prompt: str, timeout_s: float) -> str:
        model = cfg.get("model") or "gemini-1.5-flash"
        endpoint = provider_url("gemini", cfg["endpoint"], "generate", model=model)
        payload = {
            "contents": [
                {
                    "parts": [
                        {"text": f"{self.SYSTEM_PROMPT}\n\n{prompt}"}
                    ]
                }
            ],
            "generationConfig": {
                "temperature": float(cfg["temperature"]),
            },
        }
        data = await self._request_json("POST", endpoint, cfg, payload, timeout_s)
        return _extract_gemini_text(data)

    async def _call_ollama(self, cfg: Dict[str, Any], prompt: str, timeout_s: float) -> str:
        endpoint = provider_url("ollama", cfg["endpoint"], "generate")

        model = cfg.get("model") or "llama3.1:8b"

        payload = {
            "model": model,
            "prompt": f"{self.SYSTEM_PROMPT}\n\n{prompt}",
            "stream": False,
            "format": "json",
            "options": {
                "temperature": float(cfg["temperature"]),
            },
        }
        data = await self._request_json("POST", endpoint, cfg, payload, timeout_s)
        text = data.get("response")
        if not isinstance(text, str) or not text.strip():
            raise AIAgentError("Ollama response did not contain a text payload")
        return text

    async def _call_custom(self, cfg: Dict[str, Any], prompt: str, timeout_s: float) -> str:
        endpoint = provider_url("custom", cfg["endpoint"], "generate")

        payload = {
            "provider": "custom",
            "model": cfg.get("model") or "",
            "system": self.SYSTEM_PROMPT,
            "prompt": prompt,
            "temperature": float(cfg["temperature"]),
            "format": "json",
        }
        data = await self._request_json("POST", endpoint, cfg, payload, timeout_s)

        for candidate_key in ("content", "text", "output", "response", "result"):
            val = data.get(candidate_key)
            if isinstance(val, str) and val.strip():
                return val
        return json.dumps(data, ensure_ascii=True)

    async def _request_json(self, method, url, cfg, payload=None, timeout_s=None, headers=None, *, chat_events=False):
        request_headers = {"Accept": "application/json", **(headers or {}), **auth_headers(cfg, url)}
        timeout_s = timeout_s or float(cfg["timeout_seconds"])
        client = self._http
        if cfg["tls_mode"] != "system":
            if origin(url) != origin(endpoint_url(cfg["provider"], cfg["endpoint"])):
                raise AIAgentError("Certificate trust is limited to the configured HTTPS endpoint.")
            context = tls_context(cfg["tls_mode"], cfg["tls_pem"])
            client = httpx.AsyncClient(verify=context, trust_env=False, follow_redirects=False, transport=self._transport)
        try:
            async with asyncio.timeout(timeout_s), client.stream(
                method, url, headers=request_headers, json=payload, timeout=timeout_s
            ) as response:
                status = response.status_code
                if 300 <= status < 400:
                    raise AIAgentError("The endpoint redirected the request. Enter its final URL.",
                                       kind="endpoint", upstream_status=status)
                if status in {401, 403}:
                    raise AIAgentError(f"Endpoint returned HTTP {status}. Check Authentication and model access.",
                                       kind="authentication", upstream_status=status)
                if not response.is_success:
                    parameter = None
                    if status in (400, 413, 422):
                        problem = await _provider_problem(response)
                        if problem == "context":
                            raise AIAgentError("The request exceeds the model's context window. Reduce the input or output limit, or increase context on the model server.",
                                               kind="context", upstream_status=status)
                        parameter = problem if chat_events else None
                    hint = {404: "Check the endpoint path and model ID.",
                            429: "The provider is rate-limiting requests. Try again shortly."}
                    raise AIAgentError(f"Endpoint returned HTTP {status}. {hint.get(status, 'Check the provider and model settings.')}",
                                       kind="upstream", upstream_status=status, rejected_parameter=parameter)
                if chat_events and response.headers.get("content-type", "").split(";", 1)[0].strip().lower() == "text/event-stream":
                    return {**await read_chat_events(response, 2 * 1024 * 1024), "streamed": True}
                body = bytearray()
                async for chunk in response.aiter_bytes(chunk_size=16_384):
                    if len(body) + len(chunk) > 2 * 1024 * 1024:
                        raise AIAgentError("The model response exceeded the 2 MiB limit.")
                    body.extend(chunk)
            data = json.loads(body)
            if not isinstance(data, dict):
                raise ValueError()
            if chat_events:
                data["streamed"] = False
            return data
        except (TimeoutError, httpx.TimeoutException) as exc:
            raise AIAgentError("The AI endpoint timed out.", kind="timeout") from exc
        except httpx.HTTPError as exc:
            if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                raise AIAgentError("TLS verification failed. Check the hostname and certificate chain or configure trust in Settings.", kind="tls") from exc
            raise AIAgentError("Could not connect to the AI endpoint. Check its address and service.", kind="network") from exc
        except (ValueError, RecursionError) as exc:
            raise AIAgentError("The endpoint did not return a valid response for the configured provider.", kind="protocol") from exc
        finally:
            if client is not self._http:
                await client.aclose()


async def _provider_problem(response):
    body = bytearray()
    async for chunk in response.aiter_bytes(chunk_size=4096):
        if len(body) + len(chunk) > 16 * 1024:
            return None
        body.extend(chunk)
    try:
        data = json.loads(body)
    except (ValueError, RecursionError):
        return None
    error = data.get("error") if isinstance(data, dict) else None
    if not isinstance(error, dict):
        return None
    if error.get("code") in ("context_length_exceeded", "context_window_exceeded", "max_context_length_exceeded"):
        return "context"
    message = error.get("message")
    if isinstance(message, str) and re.search(r"exceeds? (?:the )?available context size|maximum context length|context (?:window|length) exceeded", message, re.I):
        return "context"
    parameter = error.get("param")
    return parameter if parameter in ("max_tokens", "max_completion_tokens") else None


def _extract_openai_text(data: Dict[str, Any]) -> str:
    choices = data.get("choices")
    if not isinstance(choices, list) or not choices or not isinstance(choices[0], dict):
        raise AIAgentError("The endpoint did not return an OpenAI Chat Completions response. Check the provider and URL.", kind="protocol")
    choice = choices[0]
    msg = choice.get("message")
    if not isinstance(msg, dict):
        if isinstance(choice.get("text"), str) and choice["text"].strip():
            return choice["text"]
        raise AIAgentError("The OpenAI response did not include a completion message. Check the endpoint URL.", kind="protocol")
    content = msg.get("content")
    if isinstance(content, str) and content.strip():
        return content

    if isinstance(content, list):
        parts = []
        for part in content:
            if isinstance(part, dict) and part.get("type") in (None, "text", "output_text"):
                txt = part.get("text")
                if isinstance(txt, str) and txt.strip():
                    parts.append(txt)
        if parts:
            return "\n".join(parts)

    finish = choice.get("finish_reason")
    if finish == "content_filter" or msg.get("refusal"):
        raise OpenAITextUnavailable("The model refused the request or filtered the reply.")
    if finish in ("tool_calls", "function_call") or msg.get("tool_calls") or msg.get("function_call"):
        raise OpenAITextUnavailable("The model requested a tool call. Choose a model or endpoint that returns chat text.")
    if finish == "length":
        raise OpenAITextUnavailable("The model reached its output token limit before returning final text.", retryable=True)
    if msg.get("reasoning") or msg.get("reasoning_content"):
        raise OpenAITextUnavailable("The model returned reasoning without a final text reply.", retryable=True)
    raise OpenAITextUnavailable("The endpoint returned an empty chat message. Check the model and its chat template.")


def _extract_anthropic_text(data: Dict[str, Any]) -> str:
    content = data.get("content")
    if not isinstance(content, list) or not content:
        raise AIAgentError("Anthropic response missing content")

    parts = []
    for block in content:
        if isinstance(block, dict) and block.get("type") == "text":
            txt = block.get("text")
            if isinstance(txt, str):
                parts.append(txt)

    if not parts:
        raise AIAgentError("Anthropic response did not include text blocks")
    return "\n".join(parts)


def _extract_gemini_text(data: Dict[str, Any]) -> str:
    candidates = data.get("candidates")
    if not isinstance(candidates, list) or not candidates:
        raise AIAgentError("Gemini response missing candidates")

    parts = candidates[0].get("content", {}).get("parts", [])
    if not isinstance(parts, list):
        raise AIAgentError("Gemini response has invalid content parts")

    texts = []
    for part in parts:
        if isinstance(part, dict):
            txt = part.get("text")
            if isinstance(txt, str):
                texts.append(txt)
    if not texts:
        raise AIAgentError("Gemini response did not include text")
    return "\n".join(texts)


def _extract_json_obj(text: str) -> Dict[str, Any]:
    """Extract a JSON object from a model response.

    Models sometimes wrap JSON in markdown fences or prose. This tries direct parse,
    fenced JSON parse, and first-brace/last-brace extraction.
    """
    if not isinstance(text, str):
        return {}

    clean = text.strip()
    if not clean:
        return {}

    # Direct JSON object
    try:
        parsed = json.loads(clean)
        if isinstance(parsed, dict):
            return parsed
    except Exception:
        pass

    # JSON inside fenced block
    fenced = re.findall(r"```(?:json)?\s*(\{[\s\S]*?\})\s*```", clean, flags=re.IGNORECASE)
    for candidate in fenced:
        try:
            parsed = json.loads(candidate)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            continue

    # First { ... last }
    first = clean.find("{")
    last = clean.rfind("}")
    if first != -1 and last != -1 and first < last:
        snippet = clean[first:last + 1]
        try:
            parsed = json.loads(snippet)
            if isinstance(parsed, dict):
                return parsed
        except Exception:
            return {}

    return {}
