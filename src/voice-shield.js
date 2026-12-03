// Core Twilio ConversationRelay session shield built on @eyeoverthink/sva-gate.
// Enforces fail-closed PII/secret sealing on inbound ASR voice prompts + outbound TTS tokens,
// and mints Ed25519 + RFC 6962 Merkle SVA-ER/1 compliance receipts upon call completion.

import {
  SealSession,
  StreamSealGuard,
  detect,
  evaluateOpeg1,
  generateEd25519Keypair,
  keypairFromSeedHex,
  mintSvaEr1,
  scanInjection,
  stripHidden,
  wrapUntrusted,
} from '@eyeoverthink/sva-gate';
import { normalizeSpokenPii } from './spoken-normalizer.js';

function escapeXml(s) {
  return String(s ?? '')
    .replace(/&/g, '&amp;')
    .replace(/"/g, '&quot;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;');
}

/**
 * Render valid Twilio TwiML connecting an inbound voice call to ConversationRelay.
 */
export function buildConversationRelayTwiml({
  wsUrl,
  welcomeGreeting = 'Hello! You are connected to SVA Voice Shield. Your call privacy is protected automatically.',
  ttsProvider = 'ElevenLabs',
  voice = 'cgSgspJ2msm6clMCkdW9',
  dtmfDetection = 'true',
} = {}) {
  return [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<Response>',
    '  <Connect>',
    `    <ConversationRelay url="${escapeXml(wsUrl)}" welcomeGreeting="${escapeXml(welcomeGreeting)}" ttsProvider="${escapeXml(ttsProvider)}" voice="${escapeXml(voice)}" dtmfDetection="${escapeXml(dtmfDetection)}" />`,
    '  </Connect>',
    '</Response>',
  ].join('\n');
}

/**
 * Per-call state container maintaining a shared SealSession, Merkle event log, and compliance receipt.
 */
export class VoiceShieldSession {
  constructor({ callSid = 'CA_UNSPECIFIED', sessionId = 'VX_UNSPECIFIED', from = '', to = '' } = {}) {
    this.callSid = String(callSid);
    this.sessionId = String(sessionId);
    this.sealSession = new SealSession();
    this.events = [];
    this.turns = 0;
    this.interruptCount = 0;
    this.dtmfMaskedCount = 0;
    this.spokenPatternsNormalized = 0;
    this.outboundBlocks = 0;
    this.injectionAttemptsBlocked = 0;
    this.startedAt = new Date().toISOString();

    // Immediately seal caller & callee phone metadata so E.164 numbers never enter LLM prompts or receipts.
    this.sealedCaller = from ? this.sealStringQuick(from, 'PHONE') : 'unknown';
    this.sealedCallee = to ? this.sealStringQuick(to, 'PHONE') : 'unknown';

    this.events.push({
      kind: 'call.setup',
      actor: 'twilio-conversation-relay',
      ts: this.startedAt,
      data: { callSid: this.callSid, sessionId: this.sessionId, sealedCaller: this.sealedCaller },
    });
  }

  sealStringQuick(val, fallbackType = 'PHONE') {
    const spans = detect(val);
    if (spans.length > 0) return this.sealSession.apply(val, spans);
    return this.sealSession.placeholder(fallbackType, val);
  }

  /**
   * Process one Twilio ConversationRelay `prompt` turn before LLM dispatch.
   */
  handlePrompt(voicePrompt, { chunkSize = 10 } = {}) {
    this.turns++;
    const raw = String(voicePrompt ?? '');
    const norm = normalizeSpokenPii(raw);
    this.spokenPatternsNormalized += norm.spokenPatternsNormalized;

    const cleanText = stripHidden(norm.normalizedText);
    const injection = scanInjection(raw);
    if (injection.suspicious) this.injectionAttemptsBlocked++;

    const guard = new StreamSealGuard({ session: this.sealSession, mode: 'seal' });
    let sealedPrompt = '';
    for (let i = 0; i < cleanText.length; i += chunkSize) {
      sealedPrompt += guard.push(cleanText.slice(i, i + chunkSize));
    }
    sealedPrompt += guard.flush();

    const audit = this.sealSession.audit(sealedPrompt);
    const wrapped = wrapUntrusted(`twilio:${this.callSid}:turn${this.turns}`, sealedPrompt);

    this.events.push({
      kind: 'call.prompt_sealed',
      actor: 'stream-seal-guard',
      ts: new Date().toISOString(),
      data: {
        turn: this.turns,
        redactedTotal: this.sealSession.size,
        spokenNormalized: norm.spokenPatternsNormalized,
        injectionSuspicious: injection.suspicious,
        auditClean: audit.clean,
      },
    });

    return {
      ok: audit.clean,
      turn: this.turns,
      sealedPrompt,
      quarantinedPrompt: wrapped.text,
      redactedTotal: this.sealSession.size,
      spokenPatternsNormalized: norm.spokenPatternsNormalized,
      injection,
      auditClean: audit.clean,
    };
  }

  /**
   * Egress guard checked BEFORE sending any LLM token to Twilio TTS (`{ type: "text", token }`).
   */
  auditOutboundToken(token) {
    const s = String(token ?? '');
    const audit = this.sealSession.audit(s);
    if (!audit.clean) {
      this.outboundBlocks++;
      this.events.push({
        kind: 'call.outbound_leak_blocked',
        actor: 'egress-membrane',
        ts: new Date().toISOString(),
        data: { leakTypes: audit.leaks },
      });
      return { clean: false, token: '[REDACTED FOR CALL PRIVACY]', leaks: audit.leaks };
    }
    return { clean: true, token: s, leaks: [] };
  }

  recordInterrupt(utteranceUntilInterrupt = '') {
    this.interruptCount++;
    this.events.push({
      kind: 'call.interrupt',
      actor: 'twilio-barge-in',
      ts: new Date().toISOString(),
      data: { interruptNumber: this.interruptCount, truncatedChars: String(utteranceUntilInterrupt).length },
    });
  }

  recordDtmf() {
    this.dtmfMaskedCount++;
    this.events.push({
      kind: 'call.dtmf_masked',
      actor: 'twilio-dtmf',
      ts: new Date().toISOString(),
      data: { dtmfCount: this.dtmfMaskedCount },
    });
  }

  /**
   * Mint and verify a signed Ed25519 + RFC 6962 Merkle SVA-ER/1 compliance receipt at call hang-up.
   */
  finalizeAndMintReceipt({ seedHex = null } = {}) {
    const kp = seedHex ? keypairFromSeedHex(seedHex) : generateEd25519Keypair();
    const complianceSummary = {
      callSid: this.callSid,
      sessionId: this.sessionId,
      turnsProcessed: this.turns,
      piiAndSecretsSealed: this.sealSession.size,
      spokenPatternsNormalized: this.spokenPatternsNormalized,
      injectionAttemptsFlagged: this.injectionAttemptsBlocked,
      outboundTtsLeaksBlocked: this.outboundBlocks,
      bargeInInterrupts: this.interruptCount,
      dtmfDigitsMasked: this.dtmfMaskedCount,
      rawPiiStoredInReceipt: false,
    };

    const minted = mintSvaEr1({
      agencyName: 'sva-voice-shield',
      missionId: `call_${this.callSid}`,
      rSan: complianceSummary,
      events: this.events,
      clockStatus: 'unattested',
      keypair: kp,
    });

    const opegCheck = evaluateOpeg1(minted.opegEnvelope);
    const receiptAudit = this.sealSession.audit(JSON.stringify(minted.receipt));
    if (!opegCheck.ok || !receiptAudit.clean) {
      return {
        ok: false,
        reason: !opegCheck.ok ? `OPEG self-check failed: ${opegCheck.reason}` : 'PII leaked into receipt',
      };
    }

    return {
      ok: true,
      callSid: this.callSid,
      fxId: minted.fxId,
      publicKeyHex: minted.publicKeyHex,
      complianceSummary,
      deliverable: minted.deliverable,
      receipt: minted.receipt,
      opegEnvelope: minted.opegEnvelope,
      opegCheck,
      zeroRawPiiVerified: receiptAudit.clean,
    };
  }
}
