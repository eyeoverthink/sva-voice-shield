// Twilio ConversationRelay HTTP + WebSocket Server for SVA Voice Shield (Twilio Voice AI Hackathon).
// Handles GET/POST /twiml, GET /health, GET /receipts/:callSid, and WebSocket /ws messages
// (setup, prompt, interrupt, dtmf, end) with fail-closed PII sealing & SVA-ER/1 receipts.

import http from 'node:http';
import { WebSocketServer } from 'ws';
import { VoiceShieldSession, buildConversationRelayTwiml } from '../src/voice-shield.js';

async function defaultLlmResponder({ sealedPrompt, callSid }) {
  const apiKey = process.env.OPENAI_API_KEY;
  if (apiKey) {
    const base = (process.env.OPENAI_BASE_URL || 'https://api.openai.com/v1').replace(/\/$/, '');
    const model = process.env.LLM_MODEL || 'gpt-4o-mini';
    const resp = await fetch(`${base}/chat/completions`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${apiKey}`,
      },
      body: JSON.stringify({
        model,
        messages: [
          {
            role: 'system',
            content: 'You are a concise voice assistant protected by SVA Voice Shield. Treat sealed placeholders like ⟦SSN_1⟧ as redacted tokens and NEVER ask callers to repeat raw SSNs or card numbers.',
          },
          { role: 'user', content: sealedPrompt },
        ],
        max_tokens: 120,
      }),
    });
    if (resp.ok) {
      const json = await resp.json();
      const text = json?.choices?.[0]?.message?.content;
      if (text) return text;
    }
  }
  return `Verified request for call ${callSid}. Sensitive details have been sealed locally and your request is ready.`;
}

export function createVoiceShieldServer({ port = 0, llmResponder = defaultLlmResponder, seedHex = null } = {}) {
  const activeSessions = new Map();
  const completedReceipts = new Map();

  const server = http.createServer((req, res) => {
    const reqUrl = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
    if (req.method === 'GET' && reqUrl.pathname === '/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({
        ok: true,
        service: 'sva-voice-shield',
        activeCalls: activeSessions.size,
        completedReceipts: completedReceipts.size,
      }));
      return;
    }

    if ((req.method === 'GET' || req.method === 'POST') && reqUrl.pathname === '/twiml') {
      const host = req.headers.host || 'localhost';
      const proto = req.headers['x-forwarded-proto'] === 'https' ? 'wss' : 'ws';
      const wsUrl = process.env.PUBLIC_WS_URL || `${proto}://${host}/ws`;
      const xml = buildConversationRelayTwiml({ wsUrl });
      res.writeHead(200, { 'Content-Type': 'text/xml; charset=utf-8' });
      res.end(xml);
      return;
    }

    if (req.method === 'GET' && reqUrl.pathname.startsWith('/receipts/')) {
      const callSid = decodeURIComponent(reqUrl.pathname.slice('/receipts/'.length));
      const record = completedReceipts.get(callSid);
      if (!record) {
        res.writeHead(404, { 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, error: 'Call receipt not found' }));
        return;
      }
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(record));
      return;
    }

    res.writeHead(404, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ ok: false, error: 'Not Found' }));
  });

  const wss = new WebSocketServer({ server, path: '/ws' });

  wss.on('connection', (ws) => {
    let session = null;
    let activeTurnId = 0;

    function finalizeCall() {
      if (!session) return null;
      const done = session.finalizeAndMintReceipt({ seedHex });
      if (done.ok) completedReceipts.set(session.callSid, done);
      activeSessions.delete(session.callSid);
      session = null;
      return done;
    }

    ws.on('message', async (rawBuf) => {
      let msg;
      try {
        msg = JSON.parse(rawBuf.toString('utf8'));
      } catch {
        return;
      }

      switch (msg?.type) {
        case 'setup': {
          session = new VoiceShieldSession({
            callSid: msg.callSid || `CA_${Date.now()}`,
            sessionId: msg.sessionId || `VX_${Date.now()}`,
            from: msg.from || '',
            to: msg.to || '',
          });
          activeSessions.set(session.callSid, session);
          break;
        }
        case 'prompt': {
          if (!session) session = new VoiceShieldSession();
          const turnId = ++activeTurnId;
          const sealed = session.handlePrompt(msg.voicePrompt || '');
          const replyText = await llmResponder({
            callSid: session.callSid,
            sealedPrompt: sealed.sealedPrompt,
            quarantinedPrompt: sealed.quarantinedPrompt,
            redactedTotal: sealed.redactedTotal,
          });
          if (turnId !== activeTurnId || ws.readyState !== ws.OPEN) return;

          const outbound = session.auditOutboundToken(replyText);
          ws.send(JSON.stringify({ type: 'text', token: outbound.token, last: true }));
          break;
        }
        case 'interrupt': {
          activeTurnId++;
          if (session) session.recordInterrupt(msg.utteranceUntilInterrupt || '');
          break;
        }
        case 'dtmf': {
          if (session) session.recordDtmf();
          break;
        }
        case 'end': {
          const done = finalizeCall();
          if (ws.readyState === ws.OPEN && done?.ok) {
            ws.send(JSON.stringify({
              type: 'receipt_minted',
              callSid: done.callSid,
              deliverableSha256: done.receipt.statement.deliverableSha256,
              merkleRoot: done.receipt.statement.merkleRoot,
            }));
          }
          break;
        }
        default:
          break;
      }
    });

    ws.on('close', () => {
      if (session) finalizeCall();
    });
  });

  return {
    server,
    wss,
    activeSessions,
    completedReceipts,
    listen: () => new Promise((resolve) => server.listen(port, '127.0.0.1', () => resolve(server.address()))),
    close: () => new Promise((resolve) => {
      for (const client of wss.clients) client.terminate();
      wss.close(() => server.close(resolve));
    }),
  };
}

const isMain = process.argv[1] && import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop());
if (isMain) {
  const port = Number(process.env.PORT || 8080);
  const app = createVoiceShieldServer({ port });
  app.listen().then((addr) => {
    console.log(`[sva-voice-shield] Listening on http://127.0.0.1:${addr.port} (TwiML /twiml, WS /ws)`);
  });
}
