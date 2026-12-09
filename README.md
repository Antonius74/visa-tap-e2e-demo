# Visa TAP · local E2E lab

Progetto autonomo per esplorare il protocollo Visa Trusted Agent Protocol (TAP) con una demo e-commerce locale. Mostra una richiesta firmata con HTTP Message Signatures (RFC 9421), un Agentic Payment Container verificato dal merchant e una chiamata MCP Streamable HTTP a un mock di pagamento. Il repository è separato da `mcp_npg` e non contiene il server Nexi né i documenti Visa forniti come riferimenti.

> **Solo laboratorio:** non è una certificazione Visa o un’integrazione VDP/Nexi. Il key store, il merchant, il PSP/acquirer, il circuito, l’issuer e i risultati finanziari sono mock locali. Non vengono contattati Visa o Nexi e non vanno inserite carte, token o credenziali reali.

## Avvio

Requisiti: Python 3.11 o successivo.

```bash
python3 -m venv .venv
.venv/bin/pip install -e .
./run_demo.sh
```

Apri [http://127.0.0.1:8084](http://127.0.0.1:8084). I servizi si arrestano con `Ctrl+C`. Per scegliere altre porte:

```bash
VISA_DEMO_WEB_PORT=8184 VISA_DEMO_MCP_PORT=8185 ./run_demo.sh
```

Il server web ascolta su loopback; il mock MCP usa l’endpoint locale `/mcp`. La demo genera chiavi Ed25519 effimere in memoria nel browser. Non richiede chiavi API o accesso alla rete esterna.

## Componenti

- **Agent browser demo:** genera una coppia Ed25519 temporanea, firma la richiesta HTTP e, nel percorso di pagamento, firma il container.
- **Merchant TAP verifier:** controlla gli header, la chiave pubblica registrata nel key store locale, tag, nonce, timestamp e firme.
- **Key store locale:** registra chiavi pubbliche effimere e dimostra il lookup `GET /keys?keyID=...`. Non è il servizio chiavi Visa.
- **Merchant checkout:** crea un ordine di test e richiede il consenso esplicito dell’utente per il relativo importo.
- **Payment adapter / MCP client:** usa MCP Streamable HTTP (`initialize`, `tools/list`, `tools/call`) per invocare `visa_demo_authorize` nel server FastMCP mock.
- **PSP/acquirer, Visa network e issuer mock:** mostrano gli esiti di autenticazione e autorizzazione. Non rappresentano messaggi ISO 8583, autorizzazioni o settlement reali.

## 1. Agent Recognition Signature

Il client invia gli header standard `Signature-Input` e `Signature`. TAP distingue un’interazione di browsing da una richiesta di pagamento con i tag `agent-browser-auth` e `agent-payer-auth`.

```http
POST /api/run HTTP/1.1
Host: 127.0.0.1:8084
Signature-Input: sig2=("@authority" "@path");created=1796754000;expires=1796754090;keyid="demo-key-a1b2c3d4e5f6";alg="Ed25519";nonce="<base64-nonce>";tag="agent-payer-auth"
Signature: sig2=:<firma-base64>:
Content-Type: application/json
```

I componenti coperti sono `@authority` e `@path`. I parametri sono `created`, `expires`, `keyid`, `alg`, `nonce` e `tag`. Il server ricostruisce il signature base, verifica Ed25519, richiede un `keyid` conosciuto, accetta solo i tag ammessi, controlla il periodo di validità e rifiuta nonce già usati. La finestra temporale del demo non può superare otto minuti.

La firma TAP riconosce l’agente e lo scopo dell’interazione; non è una firma di tutti i campi JSON del checkout. I metadati didattici come ordine e importo sono mostrati separatamente. La demo non li presenta come claim TAP autenticati.

### Nota sulle varianti negli esempi pubblici

La documentazione Visa pubblica e il relativo esempio software non sono uniformi in tutti i dettagli: ad esempio si trovano `keyid` e `keyId`, e differenze nella serializzazione d’esempio del signature base. Il demo usa `keyid` minuscolo, coerente con la sintassi dei parametri Structured Fields di RFC 9421, e include nel signature base tutti i parametri serializzati. Prima di un’integrazione reale occorre verificare il profilo assegnato da Visa con test di interoperabilità e certificazione.

## 2. Agentic Payment Container

Nel percorso `agent-payer-auth`, il body contiene un container di pagamento con i campi minimi `nonce`, `kid`, `alg` e `signature`. Il merchant controlla che `nonce` sia uguale a quello dell’header HTTP e che `kid` corrisponda al `keyid` della firma.

```json
{
  "agenticPaymentContainer": {
    "nonce": "<lo stesso nonce dell'header>",
    "paymentCredentialsHash": {},
    "kid": "demo-key-a1b2c3d4e5f6",
    "alg": "Ed25519",
    "demoMockPayment": { "fixture": "solo locale" },
    "signature": "<firma-base64>"
  }
}
```

`paymentCredentialsHash` è vuoto: nessun PAN o CVV viene acquisito o trasmesso. `demoMockPayment` è un’estensione didattica locale che permette al mock di eseguire un percorso di test. Non è un campo Visa né una struttura interoperabile. Il mock offre due fixture: riferimento sintetico con integrità HMAC locale, oppure oggetto sintetico cifrato con RSA-OAEP. Questi metodi non sono profili crittografici TAP, Visa o Nexi.

La specifica pubblica descrive il `credentialHash` come hash dei dati carta e il `payload` come Payment Object cifrato con la chiave pubblica merchant. Il materiale pubblico consultato non basta a definire da solo tutti i dettagli di encoding, canonicalizzazione, algoritmo, onboarding chiavi e test vector necessari a una realizzazione interoperabile; il progetto quindi non implementa quei payload reali.

## 3. Key lookup, Visa Developer Platform e VDP

La demo espone `GET /keys?keyID=<kid>` per dimostrare il lookup della chiave pubblica tramite identificatore. Restituisce una chiave Ed25519 effimera registrata nella memoria del processo e marca la risposta `LOCAL MOCK`. Il riavvio azzera la registrazione.

Questo endpoint non è l’endpoint Visa e non contatta la Visa Developer Platform. VDP è il portale/piattaforma d’integrazione Visa; il key store TAP è un servizio distinto. Per una connessione reale servono onboarding, credenziali e endpoint assegnati, issuer trust, politiche di cache, revoca e rotazione chiavi, configurazione di CDN/proxy e certificazione Visa.

## Flusso E2E e scenari

1. Il browser crea la chiave temporanea e registra solo la parte pubblica nel key store mock.
2. Il client firma la richiesta HTTP e invia `Signature-Input` / `Signature` al merchant locale.
3. Il merchant verifica firma, chiave, tag, timestamp e nonce; chiavi sconosciute e firme alterate vengono respinte prima della chiamata MCP.
4. Il merchant mostra il checkout sintetico; l’utente deve confermare esplicitamente l’importo.
5. Nel percorso payment, il merchant verifica firma e nonce del container TAP e poi valida separatamente la fixture di pagamento locale.
6. Il client MCP invoca il tool `visa_demo_authorize` sul mock FastMCP locale. La timeline mostra richiesta, risposta e ruoli.
7. Il mock simula autenticazione, routing e decisione issuer e restituisce un ID operazione fittizio. Non avvengono addebito, clearing o settlement.

La UI permette di provare: agente registrato, key ID sconosciuto, firma alterata, tag browsing, consenso utente mancante, challenge riuscita o fallita, issuer approve/decline e i due tipi di fixture di pagamento.

## Struttura

```text
visa_tap_demo/
├── README.md
├── pyproject.toml
├── run_demo.sh
├── run_demo.py       # avvia i due servizi locali
├── demo_web.py       # merchant/verifier e client MCP
├── visa_mock_mcp.py  # mock FastMCP per il pagamento
└── index.html        # UI E2E e timeline applicativa
```

## Verifiche eseguite

- Firma HTTP TAP riconosciuta e pagamento mock completato.
- Firma del Payment Container verificata; nonce e key ID corrispondenti agli header.
- Key ID sconosciuto e firma alterata bloccati prima della chiamata MCP.
- Tag `agent-browser-auth` riconosciuto come browsing e non autorizzato al pagamento.
- Replay del nonce bloccato.
- Fixture HMAC locale e fixture RSA-OAEP locale completate.

## Punti da concordare prima dell’integrazione

- Processo Visa di partecipazione/onboarding, ruoli e certificazione per agent, merchant, CDN e issuer.
- URL del key store Visa, schema effettivo, autenticazione, gestione issuer/`keyid`, cache TTL, revoca e rotazione.
- Profilo RFC 9421 assegnato, algoritmo, casing dei parametri, canonicalizzazione, copertura body/header e requisiti anti-replay.
- Schema completo, byte esatti e algoritmo di firma per Consumer Recognition e Agentic Payment Container.
- Algoritmo, encoding e test vector per `paymentCredentialsHash`.
- Profilo del Payment Object, cifratura e onboarding della chiave pubblica merchant presso gli schemi.
- Mapping Nexi/acquirer per token, cryptogram, 3DS/SCA, callback, idempotenza, error handling e certificazione.
- Requisiti PCI DSS, privacy, retention e logging.

## Riferimenti ufficiali

- [Visa TAP specifications](https://developer.visa.com/docs/trusted-agent-protocol/trusted-agent-protocol-specifications)
- [Visa TAP documentation](https://developer.visa.com/docs/trusted-agent-protocol)
- [Visa sample implementation](https://github.com/visa/trusted-agent-protocol)
- [RFC 9421 · HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421)
