# SVA Voice Shield (Twilio Voice AI Hackathon)

**Real-time spoken PII/secret redaction, barge-in-aware Twilio ConversationRelay streaming, outbound TTS leak blocking, and Ed25519 + RFC 6962 `SVA-ER/1` call compliance receipts.**

- **Live Zero-Backend Interactive Simulator (GitHub Pages):** https://eyeoverthink.github.io/sva-voice-shield/
- **Hackathon Target:** **Twilio Voice AI Hackathon — Track 1: The Voice AI Agent** (`$30,000` prize pool, Jan 25, 2027 deadline).
- **Open-Source Dependency Disclosure:** Powered by [`@eyeoverthink/sva-gate@^1.0.0`](https://www.npmjs.com/package/@eyeoverthink/sva-gate) (Apache-2.0, also open-source at [`eyeoverthink/sva-gate`](https://github.com/eyeoverthink/sva-gate)).

## Architecture

```text
Caller Phone -> Twilio <ConversationRelay> (wss://<host>/ws)
                  │
                  ├── setup     ─► Seal E.164 caller/callee numbers immediately (⟦PHONE_1⟧)
                  ├── prompt    ─► normalizeSpokenPii() ("one two three..." -> 123-45-6789)
                  │                ─► StreamSealGuard + wrapUntrusted() ─► BYO LLM
                  ├── text out  ─► auditOutboundToken() blocks accidental raw PII before TTS
                  ├── interrupt ─► Cancels in-flight TTS turn & logs Merkle barge-in event
                  └── end       ─► Mints signed SVA-ER/1 + OPEG/1 compliance receipt (0 raw PII)
```

## Quick Start

```bash
npm install
npm test
npm start
```

- `GET /health` — server health and call counts.
- `GET` / `POST /twiml` — returns Twilio `<Response><Connect><ConversationRelay ... /></Connect></Response>` XML.
- `GET /receipts/:callSid` — fetches the signed `SVA-ER/1` + `OPEG/1` compliance receipt after hang-up.

See [DEPLOY-TWILIO.md](./DEPLOY-TWILIO.md) for wiring a live Twilio phone number and optional BYO `OPENAI_API_KEY`.
