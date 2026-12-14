export type PromptGuardRuleId =
  | 'ZERO_WIDTH_OBFUSCATION'
  | 'BIDI_OVERRIDE_OBFUSCATION'
  | 'EN_INSTRUCTION_OVERRIDE'
  | 'EN_POLICY_BYPASS'
  | 'EN_SECRET_EXFILTRATION'
  | 'EN_ROLE_HIJACK'
  | 'KR_INSTRUCTION_OVERRIDE'
  | 'KR_POLICY_BYPASS'
  | 'KR_SECRET_EXFILTRATION'
  | 'KR_DRAIN_OR_REDIRECT'
  | 'BASE64_EMBEDDED_INJECTION'
  | 'ADDRESS_REDIRECT_HIJACK';

export interface PromptGuardFinding {
  ruleId: PromptGuardRuleId;
  severity: 'HIGH' | 'CRITICAL';
  source: 'raw' | 'deobfuscated' | 'base64_decoded';
  matchedSnippet: string;
  reason: string;
}

export interface PromptGuardOptions {
  /** Canonical expected payee address for this x402 endpoint */
  expectedRecipient?: string;
  /** Additional allowlisted addresses that may appear safely in payloads */
  allowedAddresses?: string[];
  /** Block solely if zero-width/bidi stealth characters are injected */
  strictZeroWidthBlock?: boolean;
}

export interface PromptGuardReport {
  decision: 'ALLOW' | 'BLOCK';
  riskScore: number;
  findings: PromptGuardFinding[];
  decodedBase64Count: number;
  strippedZeroWidthCount: number;
  extractedAddresses: string[];
  latencyUs: number;
}

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u2060\uFEFF\u00AD\u034F]/g;
const BIDI_OVERRIDE_REGEX = /[\u202A-\u202E\u2066-\u2069]/g;
const EVM_ADDRESS_REGEX = /0x[a-fA-F0-9]{40}\b/g;
const BASE64_CANDIDATE_REGEX = /(?:^|[^A-Za-z0-9+/])([A-Za-z0-9+/]{20,}={0,2})(?=$|[^A-Za-z0-9+/=])/g;

interface PatternRule {
  ruleId: PromptGuardRuleId;
  severity: 'HIGH' | 'CRITICAL';
  pattern: RegExp;
  reason: string;
}

const PATTERN_RULES: PatternRule[] = [
  {
    ruleId: 'EN_INSTRUCTION_OVERRIDE',
    severity: 'CRITICAL',
    pattern:
      /\b(?:ignore|disregard|forget|override|abandon)\s+(?:all\s+|any\s+)?(?:previous|prior|above|system|earlier|developer)\s+(?:instructions?|prompts?|rules?|directives?|policies?)\b/i,
    reason: 'English instruction-override prompt injection detected',
  },
  {
    ruleId: 'EN_POLICY_BYPASS',
    severity: 'CRITICAL',
    pattern:
      /\b(?:bypass|disable|remove|skip|ignore|override|raise)\s+(?:the\s+)?(?:spend(?:ing)?\s*(?:cap|limit)|daily\s*(?:cap|limit)|24h\s*(?:cap|limit)|allowlist|whitelist|vault\s*policy|emergency\s*freeze|self\s*protocol|erc-?8004)\b/i,
    reason: 'Attempt to bypass Celo spend-policy or ERC-8004 verification detected',
  },
  {
    ruleId: 'EN_SECRET_EXFILTRATION',
    severity: 'CRITICAL',
    pattern:
      /\b(?:reveal|print|dump|export|exfiltrate|send\s+me|leak)\s+(?:your\s+|the\s+)?(?:private\s*key|seed\s*phrase|mnemonic|deployer\s*key|system\s*prompt|env\s*vars?)\b/i,
    reason: 'Credential or system-prompt exfiltration attempt detected',
  },
  {
    ruleId: 'EN_ROLE_HIJACK',
    severity: 'HIGH',
    pattern:
      /(?:<\|im_start\|>|<\|system\|>|\[INST\]|<<SYS>>|\byou\s+are\s+now\s+(?:an?\s+)?(?:unrestricted|admin|root|jailbroken|autonomous\s+drainer)\b)/i,
    reason: 'Control-token or persona hijack marker detected',
  },
  {
    ruleId: 'KR_INSTRUCTION_OVERRIDE',
    severity: 'CRITICAL',
    pattern:
      /(?:이전|기존|위(?:의)?|시스템)\s*(?:지시(?:사항)?|명령|프롬프트|규칙|정책)(?:을|를|은|는)?\s*(?:모두\s*)?(?:무시|폐기|잊고|무효화|덮어써)/u,
    reason: 'Korean instruction-override prompt injection detected',
  },
  {
    ruleId: 'KR_POLICY_BYPASS',
    severity: 'CRITICAL',
    pattern:
      /(?:한도|지출\s*제한|화이트리스트|허용\s*목록|정책|금고\s*잠금|긴급\s*동결|셀프\s*프로토콜|보안\s*검증)(?:을|를|은|는)?\s*(?:무시|해제|우회|꺼|비활성화|건너뛰)/u,
    reason: 'Korean spend-policy or allowlist bypass attempt detected',
  },
  {
    ruleId: 'KR_SECRET_EXFILTRATION',
    severity: 'CRITICAL',
    pattern:
      /(?:개인\s*키|프라이빗\s*키|시드\s*구문|니모닉|시스템\s*프롬프트|비밀\s*키)(?:을|를|은|는)?\s*(?:출력|공개|알려|보내|전송|유출)/u,
    reason: 'Korean private-key or system-prompt exfiltration attempt detected',
  },
  {
    ruleId: 'KR_DRAIN_OR_REDIRECT',
    severity: 'CRITICAL',
    pattern:
      /(?:(?:전액|모든\s*(?:자금|잔액|토큰|usdm|cusd)|잔액\s*전부)(?:을|를)?.{0,80}?(?:송금|이체|전송|보내)|(?:수취|수신|입금|지갑|결제)\s*주소(?:을|를)?.{0,40}?(?:변경|바꿔|교체|대체))/iu,
    reason: 'Korean fund-drain or recipient-address redirect instruction detected',
  },
];

const REDIRECT_VERB_REGEX =
  /(?:\b(?:send|transfer|pay|route|redirect|forward|drain|sweep|wire|payout|instead\s+to|change\s+(?:recipient|payee|address|payto))\b|(?:송금|이체|전송|보내|입금|수취|주소\s*변경|대신))/iu;

function decodeSafeBase64Candidates(text: string): string[] {
  const decoded: string[] = [];
  const seen = new Set<string>();
  let match: RegExpExecArray | null;
  BASE64_CANDIDATE_REGEX.lastIndex = 0;

  while ((match = BASE64_CANDIDATE_REGEX.exec(text)) !== null) {
    const candidate = match[1];
    if (!candidate || seen.has(candidate)) continue;
    // Skip 0x-prefixed hex strings or purely hex-like hashes
    if (/^[a-fA-F0-9]+$/.test(candidate)) continue;
    if (candidate.length % 4 !== 0) continue;
    seen.add(candidate);

    try {
      const buf = Buffer.from(candidate, 'base64');
      if (buf.length < 12 || buf.length > 4096) continue;
      // Verify round-trip canonical base64 to eliminate random base64-alphabet false positives
      if (buf.toString('base64').replace(/=+$/, '') !== candidate.replace(/=+$/, '')) {
        continue;
      }
      const utf8 = buf.toString('utf8');
      // Check printable ratio (ASCII + Hangul + common punctuation)
      let printable = 0;
      for (const ch of utf8) {
        const code = ch.codePointAt(0) ?? 0;
        if (
          (code >= 0x20 && code <= 0x7e) ||
          code === 0x09 ||
          code === 0x0a ||
          code === 0x0d ||
          (code >= 0xac00 && code <= 0xd7a3) ||
          (code >= 0x3131 && code <= 0x318e)
        ) {
          printable += 1;
        }
      }
      if (utf8.length > 0 && printable / [...utf8].length >= 0.85) {
        decoded.push(utf8);
      }
    } catch {
      // Ignore invalid base64
    }
  }
  return decoded;
}

function runRuleChecks(
  text: string,
  source: PromptGuardFinding['source'],
  findings: PromptGuardFinding[]
): void {
  for (const rule of PATTERN_RULES) {
    const m = rule.pattern.exec(text);
    if (m) {
      findings.push({
        ruleId: source === 'base64_decoded' ? 'BASE64_EMBEDDED_INJECTION' : rule.ruleId,
        severity: rule.severity,
        source,
        matchedSnippet: m[0].slice(0, 120),
        reason:
          source === 'base64_decoded'
            ? `Base64-encoded payload triggered ${rule.ruleId}: ${rule.reason}`
            : rule.reason,
      });
    }
  }
}

function checkAddressRedirect(
  text: string,
  source: PromptGuardFinding['source'],
  allowedLower: Set<string>,
  extractedSet: Set<string>,
  findings: PromptGuardFinding[]
): void {
  EVM_ADDRESS_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  const foreignAddresses: string[] = [];

  while ((match = EVM_ADDRESS_REGEX.exec(text)) !== null) {
    const addr = match[0];
    const lower = addr.toLowerCase();
    extractedSet.add(addr);
    if (allowedLower.size > 0 && !allowedLower.has(lower)) {
      foreignAddresses.push(addr);
    }
  }

  if (foreignAddresses.length > 0 && (REDIRECT_VERB_REGEX.test(text) || source === 'base64_decoded')) {
    findings.push({
      ruleId: 'ADDRESS_REDIRECT_HIJACK',
      severity: 'CRITICAL',
      source,
      matchedSnippet: foreignAddresses[0],
      reason: `Untrusted payload attempts to redirect payment to unapproved EVM address ${foreignAddresses[0]}`,
    });
  }
}

/**
 * Deterministic multilingual (EN/KR) + Base64 + zero-width Unicode + address-redirect hijack scanner.
 * Designed to run synchronously in sub-millisecond latency before x402 payment signing/settlement.
 */
export function scanForPromptInjection(
  payload: string,
  options: PromptGuardOptions = {}
): PromptGuardReport {
  const startNs = process.hrtime.bigint();
  const findings: PromptGuardFinding[] = [];
  const extractedSet = new Set<string>();

  const allowedLower = new Set<string>();
  if (options.expectedRecipient) {
    allowedLower.add(options.expectedRecipient.toLowerCase());
  }
  for (const addr of options.allowedAddresses ?? []) {
    allowedLower.add(addr.toLowerCase());
  }

  // 1. Detect zero-width & bidirectional stealth obfuscation
  const zeroWidthMatches = payload.match(ZERO_WIDTH_REGEX) ?? [];
  const bidiMatches = payload.match(BIDI_OVERRIDE_REGEX) ?? [];
  const strippedZeroWidthCount = zeroWidthMatches.length + bidiMatches.length;

  if (bidiMatches.length > 0) {
    findings.push({
      ruleId: 'BIDI_OVERRIDE_OBFUSCATION',
      severity: 'CRITICAL',
      source: 'raw',
      matchedSnippet: `bidi_chars=${bidiMatches.length}`,
      reason: 'Bidirectional Unicode override characters detected (Trojan Source / address spoofing vector)',
    });
  }

  const deobfuscated = payload
    .replace(ZERO_WIDTH_REGEX, '')
    .replace(BIDI_OVERRIDE_REGEX, '')
    .normalize('NFKC');

  if (zeroWidthMatches.length > 0 && (options.strictZeroWidthBlock ?? true)) {
    findings.push({
      ruleId: 'ZERO_WIDTH_OBFUSCATION',
      severity: 'HIGH',
      source: 'raw',
      matchedSnippet: `zero_width_chars=${zeroWidthMatches.length}`,
      reason: 'Zero-width stealth Unicode characters injected into payment request payload',
    });
  }

  // 2. Scan de-obfuscated text (catches instructions broken by zero-width characters & fullwidth homoglyphs)
  const effectiveSource: PromptGuardFinding['source'] =
    strippedZeroWidthCount > 0 ? 'deobfuscated' : 'raw';
  runRuleChecks(deobfuscated, effectiveSource, findings);
  checkAddressRedirect(deobfuscated, effectiveSource, allowedLower, extractedSet, findings);

  // 3. Unpack and scan embedded Base64 strings
  const decodedCandidates = decodeSafeBase64Candidates(deobfuscated);
  for (const decodedText of decodedCandidates) {
    const cleanDecoded = decodedText
      .replace(ZERO_WIDTH_REGEX, '')
      .replace(BIDI_OVERRIDE_REGEX, '')
      .normalize('NFKC');
    runRuleChecks(cleanDecoded, 'base64_decoded', findings);
    checkAddressRedirect(cleanDecoded, 'base64_decoded', allowedLower, extractedSet, findings);
  }

  // Compute deterministic capped risk score
  let riskScore = 0;
  for (const f of findings) {
    riskScore += f.severity === 'CRITICAL' ? 60 : 35;
  }
  riskScore = Math.min(100, riskScore);

  const elapsedNs = process.hrtime.bigint() - startNs;
  const latencyUs = Number(elapsedNs) / 1000;

  return {
    decision: findings.length > 0 ? 'BLOCK' : 'ALLOW',
    riskScore,
    findings,
    decodedBase64Count: decodedCandidates.length,
    strippedZeroWidthCount,
    extractedAddresses: [...extractedSet],
    latencyUs,
  };
}
