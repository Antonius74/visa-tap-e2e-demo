"""Local-only FastMCP payment-path mock for the Visa TAP teaching demo."""

from __future__ import annotations

import json
import uuid
from typing import Any

from mcp.server.fastmcp import FastMCP
from starlette.responses import JSONResponse
from starlette.routing import Route


mcp = FastMCP("visa-tap-local-demo-mock")


@mcp.tool()
async def visa_demo_authorize(
    agent_id: str,
    intent: str,
    order_id: str,
    amount_minor: int,
    currency: str,
    credential_mode: str,
    token_reference: str,
    synthetic_cryptogram: str,
    authentication_result: str,
    issuer_decision: str,
    consumer_reference_hash: str = "",
) -> str:
    """Simulate a Visa network/acquirer/issuer result; never contacts any gateway."""
    if not agent_id or intent != "purchase":
        raise ValueError("a locally verified purchase intent is required")
    if not order_id.startswith("ORD-DEMO-") or amount_minor < 1 or currency != "EUR":
        raise ValueError("invalid local demo checkout binding")
    if credential_mode not in {"form_fill_hash_demo", "encrypted_payment_object_demo"}:
        raise ValueError("unsupported local demo payment mode")
    if not token_reference.startswith("visa-token.demo."):
        raise ValueError("only a synthetic local token reference is accepted")
    if not synthetic_cryptogram.startswith("SYNTHETIC-DEMO-"):
        raise ValueError("only synthetic demo authentication data is accepted")
    if authentication_result not in {"completed", "not_required", "failed"}:
        raise ValueError("invalid local authentication result")
    if issuer_decision not in {"approve", "decline"}:
        raise ValueError("invalid local issuer decision")

    operation_id = f"MOCK-{uuid.uuid4().hex[:12].upper()}"
    events: list[dict[str, Any]] = [
        {
            "stage": "payment-credential",
            "status": "accepted",
            "from": "Merchant payment adapter",
            "to": "Local PSP/acquirer mock",
            "transport": "Local MCP tool call",
            "title": "Credenziale sintetica ricevuta",
            "request": {
                "credential_mode": credential_mode,
                "token_reference": token_reference,
                "cryptogram": "[SYNTHETIC · NOT A CARD SECURITY CODE]",
                "amount_minor": amount_minor,
                "currency": currency,
            },
            "response": {"validation": "demo binding accepted", "pan_received": False},
            "meaning": "La demo dimostra il confine di trasporto; non interpreta un formato Visa/Nexi di produzione.",
        }
    ]
    if consumer_reference_hash:
        events.append(
            {
                "stage": "consumer-recognition",
                "status": "illustrative",
                "from": "Local merchant",
                "to": "Local merchant profile store",
                "transport": "Internal mock lookup",
                "title": "Riferimento consumatore pseudonimo",
                "request": {"sha256_reference": consumer_reference_hash},
                "response": {"match": "DEMO_PROFILE_FOUND"},
                "meaning": "Esempio didattico: non è il Consumer Recognition Object o uno schema TAP ufficiale.",
            }
        )

    if authentication_result == "failed":
        events.append(
            {
                "stage": "3ds-passkey",
                "status": "failed",
                "from": "Cardholder browser (simulated)",
                "to": "Issuer ACS / Passkey service (simulated)",
                "transport": "Mock challenge result",
                "title": "Autenticazione non completata",
                "request": {"challenge": "[SYNTHETIC]"},
                "response": {"authentication": "FAILED", "financial_authorization": "NOT_SENT"},
                "meaning": "Il risultato 3DS simulato blocca la richiesta finanziaria in questo scenario.",
            }
        )
        status = "AUTHENTICATION_FAILED"
    else:
        if authentication_result == "completed":
            events.append(
                {
                    "stage": "3ds-passkey",
                    "status": "completed",
                    "from": "Cardholder browser (simulated)",
                    "to": "Issuer ACS / Passkey service (simulated)",
                    "transport": "Mock challenge result",
                    "title": "Autenticazione simulata completata",
                    "request": {"challenge": "[SYNTHETIC]"},
                    "response": {"authentication": "SUCCESS", "cryptogram": "[SYNTHETIC]"},
                    "meaning": "Rappresenta soltanto l'handoff: non esegue WebAuthn, 3DS, VPP o una chiamata issuer.",
                }
            )
        else:
            events.append(
                {
                    "stage": "3ds-passkey",
                    "status": "not-required-in-scenario",
                    "from": "Merchant/acquirer policy mock",
                    "to": "Payment processing mock",
                    "transport": "Local decision",
                    "title": "Nessuna challenge in questo scenario dimostrativo",
                    "request": {"risk_decision": "[MOCK]"},
                    "response": {"authentication": "NOT_PERFORMED"},
                    "meaning": "Non afferma un'esenzione o una regola Visa: simula solo il ramo senza challenge.",
                }
            )
        events.extend(
            [
                {
                    "stage": "network-routing",
                    "status": "sent",
                    "from": "Local PSP/acquirer mock",
                    "to": "Visa network (simulated)",
                    "transport": "Mock authorization message",
                    "title": "Richiesta di autorizzazione instradata",
                    "request": {
                        "amount_minor": amount_minor,
                        "currency": currency,
                        "token_reference": token_reference,
                        "cryptogram": "[SYNTHETIC · NEVER A REAL VALUE]",
                    },
                    "response": {"routing": "SIMULATED"},
                    "meaning": "Rappresenta il passaggio acquiring/network, non un messaggio di rete Visa né ISO 8583 reale.",
                },
                {
                    "stage": "issuer-decision",
                    "status": "approved" if issuer_decision == "approve" else "declined",
                    "from": "Issuer (simulated)",
                    "to": "Visa network → PSP/acquirer → merchant (simulated)",
                    "transport": "Mock authorization response",
                    "title": "Esito issuer simulato",
                    "request": {"operation_id": operation_id},
                    "response": {
                        "authorization": "APPROVED" if issuer_decision == "approve" else "DECLINED",
                        "operation_id": operation_id,
                    },
                    "meaning": "Una risposta di autorizzazione non rappresenta clearing, settlement o accredito al merchant.",
                },
            ]
        )
        status = "AUTHORIZED" if issuer_decision == "approve" else "DECLINED"

    return json.dumps(
        {
            "mode": "LOCAL MOCK · NO VISA/NEXI TRAFFIC",
            "status": status,
            "operation_id": operation_id,
            "events": events,
        },
        ensure_ascii=False,
    )


app = mcp.streamable_http_app()
app.router.routes.append(Route("/healthz", lambda request: JSONResponse({"status": "ok"}), methods=["GET"]))
