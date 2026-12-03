# Deploying `SVA Voice Shield` to Twilio ConversationRelay

> **Open-Source Dependency Disclosure:** `SVA Voice Shield` uses [`@eyeoverthink/sva-gate@^1.0.0`](https://www.npmjs.com/package/@eyeoverthink/sva-gate) (Apache-2.0) and `ws`.

## Environment Variables

- `PORT` (default `8080`)
- `PUBLIC_WS_URL` (e.g., `wss://your-public-host.example/ws` when running behind TLS/ngrok)
- `OPENAI_API_KEY`, `OPENAI_BASE_URL`, `LLM_MODEL` (optional BYO LLM; falls back to deterministic offline responder when unset)

## Wiring Your Twilio Number

1. Start `npm start` and expose HTTPS/WSS (e.g. via ngrok, Render, Fly.io, or Cloud Run).
2. In **Twilio Console -> Phone Numbers -> Active Numbers -> Voice & Fax**:
   - Set **A call comes in** webhook (`HTTP POST`) to `https://<your-host>/twiml`.
3. Call your Twilio number, speak an SSN/payment card, interrupt mid-reply, hang up, and inspect `GET https://<your-host>/receipts/<CallSid>` to verify the signed `SVA-ER/1` compliance receipt!
