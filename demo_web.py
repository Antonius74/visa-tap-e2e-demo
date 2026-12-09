"""Local web coordinator: TAP-style verification + MCP round-trip to local mocks."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import os
import re
import time
from typing import Any

import httpx
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed25519, padding, rsa
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import FileResponse, JSONResponse
from starlette.routing import Route


HERE = os.path.dirname(os.path.abspath(__file__))
MCP_URL = os.getenv("VISA_DEMO_MCP_URL", "http://127.0.0.1:8085/mcp")
AUDIENCE = "merchant.demo.local"
DEMO_HMAC_KEY = b"local-only-demo-key-never-use-in-production"
AGENT_DIRECTORY: dict[tuple[str, str], Any] = {}
AGENT_PUBLIC_JWKS: dict[str, dict[str, str]] = {}
USED_NONCES: dict[str, int] = {}
ISSUER_PRIVATE_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _from_b64url(value: str) -> bytes:
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


def _json(data: Any) -> JSONResponse:
    return JSONResponse(data, headers={"Cache-Control": "no-store"})


async def index(_: Request) -> FileResponse:
    return FileResponse(os.path.join(HERE, "index.html"), media_type="text/html")


async def health(_: Request) -> JSONResponse:
    return _json({"status": "ok", "scope": "loopback-only local mock"})


async def bootstrap(_: Request) -> JSONResponse:
    public = ISSUER_PRIVATE_KEY.public_key().public_numbers()
    width = 2048
    jwk = {
        "kty": "RSA",
        "alg": "RSA-OAEP-256",
        "use": "enc",
        "n": _b64url(public.n.to_bytes(width // 8, "big")),
        "e": _b64url(public.e.to_bytes(3, "big")),
        "ext": True,
        "key_ops": ["encrypt"],
    }
    return _json({
        "audience": AUDIENCE,
        "payment_object_demo_public_key": jwk,
        "warning": "Chiave effimera locale; algoritmo e formato non sono una specifica Visa.",
    })


async def register_agent(request: Request) -> JSONResponse:
    try:
        data = await request.json()
        agent_id = str(data["agent_id"])
        kid = str(data["kid"])
        jwk = data["public_jwk"]
        if agent_id != "agent.demo.visa" or not re.fullmatch(r"demo-key-[a-f0-9]{12}", kid):
            return _json({"error": "la directory locale accetta solo l'agente demo nominato"})
        if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
            return _json({"error": "chiave demo non valida"})
        key = ed25519.Ed25519PublicKey.from_public_bytes(_from_b64url(jwk["x"]))
        AGENT_DIRECTORY[(agent_id, kid)] = key
        AGENT_PUBLIC_JWKS[kid] = {"kty": "OKP", "crv": "Ed25519", "kid": kid, "x": jwk["x"], "alg": "Ed25519", "use": "sig"}
        return _json({"status": "registered-in-local-demo-directory", "agent_id": agent_id, "kid": kid})
    except Exception as exc:
        return _json({"error": f"registrazione demo non valida: {type(exc).__name__}"})


async def key_lookup(request: Request) -> JSONResponse:
    key_id = request.query_params.get("keyID", "")
    jwk = AGENT_PUBLIC_JWKS.get(key_id)
    if jwk is None:
        return _json({"error": "keyID non trovato nel key store locale"})
    return _json({"keys": [jwk], "source": "LOCAL MOCK · non Visa VDP"})


def _signature_input_parts(value: str) -> dict[str, Any]:
    # Strict parser for the RFC 9421 profile used by Visa TAP (with a local Ed25519 key).
    match = re.fullmatch(
        r'sig2=\("@authority" "@path"\);created=(\d+);expires=(\d+);'
        r'keyid="([^"\\]+)";alg="(Ed25519)";nonce="([^"\\]+)";'
        r'tag="(agent-browser-auth|agent-payer-auth)"',
        value.strip(),
    )
    if not match:
        raise ValueError("Signature-Input non conforme al profilo TAP locale")
    created, expires, keyid, alg, nonce, tag = match.groups()
    return {"created": int(created), "keyid": keyid, "alg": alg, "expires": int(expires), "nonce": nonce, "tag": tag}


def _message_signature_base(authority: str, path: str, params: dict[str, Any]) -> bytes:
    # RFC 9421 signature base from all covered components and Signature-Input parameters.
    serialized = (
        f'("@authority" "@path");created={params["created"]};expires={params["expires"]};'
        f'keyid="{params["keyid"]}";alg="{params["alg"]}";'
        f'nonce="{params["nonce"]}";tag="{params["tag"]}"'
    )
    return (
        f'"@authority": {authority}\n'
        f'"@path": {path}\n'
        f'"@signature-params": {serialized}'
    ).encode("utf-8")


def _verify_agent_request(signature_input: str, signature: str, authority: str, path: str) -> tuple[dict[str, Any], str]:
    params = _signature_input_parts(signature_input)
    kid = params["keyid"]
    registration = next(((agent_id, key) for (agent_id, key_id), key in AGENT_DIRECTORY.items() if key_id == kid), None)
    if registration is None:
        raise ValueError("keyid non presente nel key store locale mock")
    agent_id, public_key = registration
    signature_match = re.fullmatch(r"sig2=:([A-Za-z0-9+/]+={0,2}):", signature.strip())
    if not signature_match:
        raise ValueError("Signature non conforme al dizionario RFC 9421")
    try:
        sig_bytes = base64.b64decode(signature_match.group(1), validate=True)
        public_key.verify(sig_bytes, _message_signature_base(authority, path, params))
    except Exception as exc:
        raise ValueError("firma HTTP TAP non valida") from exc
    now = int(time.time())
    if params["created"] > now or params["expires"] <= now or params["expires"] - params["created"] > 480:
        raise ValueError("created/expires non validi o oltre la finestra TAP di 8 minuti")
    for nonce, expires in list(USED_NONCES.items()):
        if expires <= now:
            USED_NONCES.pop(nonce, None)
    if params["nonce"] in USED_NONCES:
        raise ValueError("nonce già usato: replay bloccato dal verifier locale")
    USED_NONCES[params["nonce"]] = params["expires"]
    params["agent_id"] = agent_id
    return params, str(kid)


def _verify_payment_container(container: dict[str, Any], params: dict[str, Any]) -> dict[str, Any]:
    required = {"nonce", "kid", "alg", "signature", "demoMockPayment"}
    if not isinstance(container, dict) or not required.issubset(container):
        raise ValueError("Agentic Payment Container: campi richiesti o fixture demo mancanti")
    if container["nonce"] != params["nonce"]:
        raise ValueError("nonce del Payment Container diverso dal nonce HTTP")
    if container["kid"] != params["keyid"] or container["alg"] != "Ed25519":
        raise ValueError("kid/alg del Payment Container non corrispondono alla firma HTTP")
    public_key = next((key for (_, key_id), key in AGENT_DIRECTORY.items() if key_id == container["kid"]), None)
    if public_key is None:
        raise ValueError("kid del Payment Container non presente nel key store locale")
    signature = container["signature"]
    try:
        sig_bytes = base64.b64decode(signature, validate=True)
        unsigned = {key: value for key, value in container.items() if key != "signature"}
        canonical = json.dumps(unsigned, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        public_key.verify(sig_bytes, canonical)
    except Exception as exc:
        raise ValueError("firma Agentic Payment Container non valida") from exc
    return container["demoMockPayment"]


def _verify_payment(data: dict[str, Any], order_id: str, amount_minor: int) -> dict[str, Any]:
    mode, envelope = data.get("credential_mode"), data.get("payment_envelope") or {}
    if mode == "form_fill_hash_demo":
        credential = envelope.get("credential") or {}
        raw = json.dumps(credential, sort_keys=True, separators=(",", ":")).encode()
        expected = hmac.new(DEMO_HMAC_KEY, raw, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(str(envelope.get("integrity_tag", "")), expected):
            raise ValueError("hash locale della credenziale non valido")
    elif mode == "encrypted_payment_object_demo":
        try:
            ciphertext = base64.b64decode(envelope["ciphertext_b64"], validate=True)
            plaintext = ISSUER_PRIVATE_KEY.decrypt(
                ciphertext,
                padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
            )
            credential = json.loads(plaintext)
        except Exception as exc:
            raise ValueError("Payment Object cifrato demo non verificabile") from exc
    else:
        raise ValueError("seleziona una modalità credenziale demo valida")
    if credential.get("order_id") != order_id or credential.get("amount_minor") != amount_minor:
        raise ValueError("credenziale non vincolata al checkout demo")
    if credential.get("currency") != "EUR":
        raise ValueError("valuta non valida nel checkout demo")
    if not str(credential.get("token_reference", "")).startswith("visa-token.demo."):
        raise ValueError("il mock accetta solo un riferimento token sintetico")
    if not str(credential.get("synthetic_cryptogram", "")).startswith("SYNTHETIC-DEMO-"):
        raise ValueError("dato di autenticazione non sintetico/non ammesso")
    return credential


async def _mcp_call(arguments: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    async with httpx.AsyncClient(timeout=httpx.Timeout(20, read=30)) as client:
        async with streamable_http_client(MCP_URL, http_client=client) as (read, write, _):
            async with ClientSession(read, write) as session:
                await session.initialize()
                listed = await session.list_tools()
                tool_names = [tool.name for tool in listed.tools]
                if "visa_demo_authorize" not in tool_names:
                    raise RuntimeError("tool demo non presente nel server MCP locale")
                result = await session.call_tool("visa_demo_authorize", arguments)
                text = next((block.text for block in result.content if getattr(block, "text", None)), "{}")
                return json.loads(text), {"tool_names": tool_names, "result_is_error": result.isError}


async def run_flow(request: Request) -> JSONResponse:
    events: list[dict[str, Any]] = []
    try:
        data = await request.json()
        if len(json.dumps(data)) > 40_000:
            return _json({"status": "BLOCKED", "events": [], "error": "richiesta demo troppo grande"})
        signature_input = request.headers.get("signature-input", "")
        signature = request.headers.get("signature", "")
        signature_params: dict[str, Any] = {}
        try:
            signature_params, kid = _verify_agent_request(
                signature_input, signature, request.url.netloc, request.url.path
            )
        except Exception as exc:
            events.append({
                "stage": "tap-edge-verification", "status": "blocked",
                "from": "Agent client (browser demo)", "to": "Merchant CDN / TAP verifier (local mock)",
                "transport": "HTTP localhost · Signature-Input / Signature",
                "title": "Agente non verificato o richiesta alterata",
                "request": {"Signature-Input": signature_input or "[missing]", "Signature": "[masked]", "keyid": "unknown/invalid"},
                "response": {"decision": "DENY", "reason": str(exc)},
                "meaning": "Il verifier controlla la firma HTTP RFC 9421, il keyid locale, tag, nonce e finestra temporale. Il key store è un mock, non VDP Visa.",
            })
            return _json({"status": "BLOCKED_AGENT", "events": events, "error": str(exc), "mcp_called": False})

        claims = data.get("demo_claims") or {}
        if not isinstance(claims, dict):
            raise ValueError("demo_claims deve essere un oggetto JSON")
        intent = "purchase" if signature_params["tag"] == "agent-payer-auth" else "browse"
        events.append({
            "stage": "tap-edge-verification", "status": "verified",
            "from": "Agent client (browser demo)", "to": "Merchant CDN / TAP verifier (local mock)",
            "transport": "HTTP localhost · RFC 9421 HTTP Message Signatures",
            "title": "Identità, firma e richiesta verificate",
            "request": {"Signature-Input": signature_input, "Signature": "sig2=:[masked base64]:", "authority": request.url.netloc, "path": request.url.path, "tag": signature_params["tag"], "keyid": kid, "alg": signature_params["alg"], "nonce": signature_params["nonce"], "created": signature_params["created"], "expires": signature_params["expires"], "demo_intent_metadata": claims.get("intent")},
            "response": {"agent_key": "FOUND IN LOCAL MOCK KEY STORE", "signature": "VALID", "replay": "NOT SEEN", "tag": signature_params["tag"]},
            "meaning": "Sintassi agent-recognition allineata al profilo Visa TAP pubblico (RFC 9421). Chiavi e directory restano mock locali; intent/order/amount qui sono metadati didattici separati e non claim della firma HTTP.",
        })
        if signature_params["tag"] != "agent-payer-auth":
            events.append({
                "stage": "intent-policy", "status": "blocked",
                "from": "Merchant policy (local mock)", "to": "Agent client",
                "transport": "Local policy decision", "title": "Intento browse: nessun checkout o pagamento",
                "request": {"intent": claims["intent"]}, "response": {"decision": "NO_PURCHASE"},
                "meaning": "Un agente autorizzato a navigare non viene automaticamente autorizzato ad acquistare.",
            })
            return _json({"status": "BROWSE_ONLY", "events": events, "mcp_called": False})

        order_id, amount_minor = str(data.get("order_id", "")), data.get("amount_minor")
        if not isinstance(amount_minor, int):
            raise ValueError("amount_minor deve essere un intero")
        events.append({
            "stage": "merchant-checkout", "status": "ready",
            "from": "Merchant checkout", "to": "Agent / cardholder",
            "transport": "Checkout API demo", "title": "Checkout guest pronto e vincolato",
            "request": {"order_id": order_id, "amount": f"€ {amount_minor / 100:.2f}", "currency": "EUR", "login_required": False},
            "response": {"status": "READY_FOR_CONFIRMATION", "signed_claims_match": True},
            "meaning": "È un ordine sintetico locale, non una sessione UCP/Nexi di produzione.",
        })
        if not data.get("user_consent"):
            events.append({
                "stage": "consumer-consent", "status": "stopped-by-user",
                "from": "Cardholder", "to": "Merchant checkout",
                "transport": "Explicit UI action", "title": "Consenso all'acquisto assente",
                "request": {"user_consent": False}, "response": {"payment": "NOT_STARTED"},
                "meaning": "Il modello non può sostituire il consenso del titolare.",
            })
            return _json({"status": "CONSENT_REQUIRED", "events": events, "mcp_called": False})
        events.append({
            "stage": "consumer-consent", "status": "confirmed",
            "from": "Cardholder", "to": "Merchant checkout",
            "transport": "Explicit UI action", "title": "Utente conferma il pagamento demo",
            "request": {"user_consent": True, "amount_minor": amount_minor},
            "response": {"decision": "CONTINUE"},
            "meaning": "Il consenso è esplicito, vincolato all'ordine e necessario per proseguire.",
        })
        consumer_hash = str(data.get("consumer_reference_hash", ""))
        if consumer_hash:
            if not re.fullmatch(r"[a-f0-9]{64}", consumer_hash):
                raise ValueError("consumer reference demo deve essere SHA-256 esadecimale")
            events.append({
                "stage": "consumer-recognition", "status": "illustrative",
                "from": "Agent client", "to": "Merchant profile mock",
                "transport": "HTTPS localhost", "title": "Riconoscimento consumatore opzionale",
                "request": {"sha256_reference": consumer_hash, "raw_identifier_sent": False},
                "response": {"match": "DEMO_PROFILE_FOUND"},
                "meaning": "Hash sintetico: non è uno schema TAP Consumer Recognition Object.",
            })

        container = data.get("agenticPaymentContainer") or {}
        payment_data = _verify_payment_container(container, signature_params)
        credential = _verify_payment(payment_data, order_id, amount_minor)
        events.append({
            "stage": "tap-payment-container", "status": "verified",
            "from": "Agent", "to": "Merchant TAP verifier",
            "transport": "JSON request body · Agentic Payment Container",
            "title": "Payment Container firmato e collegato alla richiesta",
            "request": {"nonce": container["nonce"], "kid": container["kid"], "alg": container["alg"], "paymentCredentialsHash": container.get("paymentCredentialsHash"), "signature": "[masked base64]", "demoMockPayment": "[local extension · omitted]"},
            "response": {"container_signature": "VALID", "nonce_matches_http_signature": True, "kid_matches_keyid": True},
            "meaning": "Verifica dei campi minimi TAP e della firma sul JSON in ordine ricevuto. paymentCredentialsHash è vuoto nel test; demoMockPayment è una fixture locale, non uno schema Visa.",
        })
        events.append({
            "stage": "payment-information", "status": "verified",
            "from": "Credential provider mock", "to": "Merchant/PSP boundary mock",
            "transport": "Local-only demo envelope",
            "title": "Informazione di pagamento legata a importo e ordine",
            "request": {
                "mode": payment_data["credential_mode"],
                "token_reference": credential["token_reference"],
                "cryptogram": "[SYNTHETIC · NOT A REAL CRYPTOGRAM/CVV]",
                "order_binding": order_id,
            },
            "response": {"credential_integrity": "VALIDATED LOCALLY", "pan_received": False, "cvv_received": False},
            "meaning": "Il container esterno segue i campi TAP required e la firma è legata al nonce HTTP. demoMockPayment è un'estensione locale; HMAC/RSA-OAEP non sono profili Visa.",
        })

        mcp_arguments = {
            "agent_id": signature_params["agent_id"],
            "intent": intent,
            "order_id": order_id,
            "amount_minor": amount_minor,
            "currency": "EUR",
            "credential_mode": payment_data["credential_mode"],
            "token_reference": credential["token_reference"],
            "synthetic_cryptogram": credential["synthetic_cryptogram"],
            "authentication_result": data.get("authentication_result", "completed"),
            "issuer_decision": data.get("issuer_decision", "approve"),
            "consumer_reference_hash": consumer_hash,
        }
        mcp_info = {"initialized": False, "tool_names": []}
        try:
            result, mcp_info = await _mcp_call(mcp_arguments)
        except Exception as exc:
            events.append({
                "stage": "mcp-call", "status": "error",
                "from": "Merchant payment adapter", "to": "Local FastMCP payment mock",
                "transport": "MCP Streamable HTTP · localhost:8085/mcp",
                "title": "Chiamata MCP locale non riuscita", "request": {"tool": "visa_demo_authorize"},
                "response": {"error": f"{type(exc).__name__}: {exc}"},
                "meaning": "Questa è una chiamata MCP reale al mock locale; nessun tool del server Nexi di produzione è coinvolto.",
            })
            return _json({"status": "MCP_ERROR", "events": events, "mcp_called": False})

        events.extend(
            [
                {
                    "stage": "mcp-discovery", "status": "ok",
                    "from": "Merchant demo client", "to": "FastMCP local payment mock",
                    "transport": "MCP Streamable HTTP · localhost:8085/mcp",
                    "title": "initialize + tools/list", "request": {"method": "tools/list"},
                    "response": {"tools": mcp_info["tool_names"]},
                    "meaning": "Questa tratta usa davvero il protocollo MCP sul mock locale; non chiama `mcp_npg` o Nexi.",
                },
                {
                    "stage": "mcp-call", "status": "ok",
                    "from": "Merchant payment adapter", "to": "FastMCP local payment mock",
                    "transport": "MCP Streamable HTTP · tools/call",
                    "title": "Richiesta di autorizzazione demo",
                    "request": {"name": "visa_demo_authorize", "arguments": {**mcp_arguments, "synthetic_cryptogram": "[MASKED SYNTHETIC VALUE]"}},
                    "response": {"tool_result": "received from local mock"},
                    "meaning": "Il tool `visa_demo_authorize` esiste solo in questo esempio; non è un tool Nexi/TAP del server MCP principale.",
                },
            ]
        )
        events.extend(result["events"])
        return _json({
            "status": result["status"],
            "operation_id": result.get("operation_id"),
            "mode": result["mode"],
            "events": events,
            "mcp_called": True,
        })
    except Exception as exc:
        events.append({
            "stage": "local-validation", "status": "blocked",
            "from": "Merchant demo coordinator", "to": "Browser demo",
            "transport": "HTTPS localhost", "title": "Validazione locale rifiutata",
            "request": {"sensitive_payload": "[OMITTED]"},
            "response": {"error": f"{type(exc).__name__}: {exc}"},
            "meaning": "La richiesta non è stata inviata al mock MCP.",
        })
        return _json({"status": "BLOCKED_VALIDATION", "events": events, "mcp_called": False})


app = Starlette(
    routes=[
        Route("/", index, methods=["GET"]),
        Route("/api/health", health, methods=["GET"]),
        Route("/api/bootstrap", bootstrap, methods=["GET"]),
        Route("/api/registry/register", register_agent, methods=["POST"]),
        Route("/keys", key_lookup, methods=["GET"]),
        Route("/api/run", run_flow, methods=["POST"]),
    ]
)
