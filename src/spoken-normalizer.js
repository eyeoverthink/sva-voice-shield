// Spoken-word telephony ASR normalizer for SVA Voice Shield.
// Converts spoken digit sequences ("one two three four five six seven eight nine")
// and dictated emails ("alice at example dot com") into canonical forms so @eyeoverthink/sva-gate
// Luhn, SSN, and email detectors seal them deterministically before LLM egress.

const DIGIT_WORDS = new Map([
  ['zero', '0'],
  ['oh', '0'],
  ['one', '1'],
  ['two', '2'],
  ['three', '3'],
  ['four', '4'],
  ['five', '5'],
  ['six', '6'],
  ['seven', '7'],
  ['eight', '8'],
  ['nine', '9'],
]);

/**
 * Normalize dictated SSNs, Luhn card sequences, and dictated email addresses in ASR transcripts.
 */
export function normalizeSpokenPii(text) {
  let out = String(text ?? '');
  let normalizedCount = 0;

  // 1. Dictated email pattern: "alice dot smith at example dot com" -> "alice.smith@example.com"
  out = out.replace(
    /\b([a-z0-9]+(?:\s+dot\s+[a-z0-9]+)*)\s+at\s+([a-z0-9]+(?:\s+dot\s+[a-z0-9]+)+)\b/gi,
    (_, local, domain) => {
      normalizedCount++;
      const l = local.trim().replace(/\s+dot\s+/gi, '.').replace(/\s+/g, '');
      const d = domain.trim().replace(/\s+dot\s+/gi, '.').replace(/\s+/g, '');
      return `${l}@${d}`;
    },
  );

  // 2. Consecutive spoken digit words (>= 9 digits, e.g. SSNs and payment cards)
  const digitWordPattern = /\b(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)(?:[\s,-]+(?:zero|oh|one|two|three|four|five|six|seven|eight|nine)){8,18}\b/gi;
  out = out.replace(digitWordPattern, (match) => {
    const tokens = match.toLowerCase().split(/[\s,-]+/).filter(Boolean);
    const digits = tokens.map((t) => DIGIT_WORDS.get(t)).join('');
    if (digits.length === 9) {
      normalizedCount++;
      return `${digits.slice(0, 3)}-${digits.slice(3, 5)}-${digits.slice(5)}`;
    }
    if (digits.length >= 13 && digits.length <= 19) {
      normalizedCount++;
      return digits;
    }
    return match;
  });

  // 3. Bare 9-digit SSN spoken without hyphens after SSN cue ("ssn 123456789")
  out = out.replace(
    /\b(social(?:\s+security(?:\s+number)?)?|ssn)\s+(?:is\s+)?(\d{9})\b/gi,
    (_, prefix, digits) => {
      normalizedCount++;
      return `${prefix} ${digits.slice(0, 3)}-${digits.slice(3, 5)}-${digits.slice(5)}`;
    },
  );

  return {
    normalizedText: out,
    spokenPatternsNormalized: normalizedCount,
  };
}
