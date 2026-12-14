import crypto from 'node:crypto';
import { ethers } from 'ethers';
import {
  CELO_NETWORKS,
  hashResource,
  type CeloNetworkKey,
} from './celoConfig.js';
import {
  scanForPromptInjection,
  type PromptGuardReport,
} from './promptGuard.js';
import {
  GENESIS_RECEIPT_HASH,
  type ReceiptChain,
  type SignedReceiptEntry,
} from './receiptChain.js';

export interface X402HttpRequest {
  method: string;
  path: string;
  headers: Record<string, string | undefined>;
  body?: unknown;
}

export interface X402HttpResponse {
  status: 200 | 402 | 403;
  headers: Record<string, string>;
  body: Record<string, unknown>;
}

export interface X402PaymentChallenge {
  x402Version: 1;
  scheme: 'celo-usdm-policy-vault';
  network: CeloNetworkKey;
  chainId: number;
  asset: `0x${string}`;
  assetSymbol: 'USDm';
  assetDecimals: 18;
  payTo: `0x${string}`;
  maxAmountRequiredWei: string;
  resourcePath: string;
  resourceHash: `0x${string}`;
  x402RequestId: `0x${string}`;
  policyVaultAddress: `0x${string}`;
  erc8004RegistryAddress: `0x${string}`;
  selfAgentRegistryAddress: `0x${string}`;
  selfAgentIdRequired: boolean;
  expiresAtUnix: number;
}

export interface X402PaymentHeaderPayload {
  x402Version: 1;
  x402RequestId: `0x${string}`;
  agentAddress: `0x${string}`;
  selfNullifierHash?: `0x${string}`;
  recipientAddress: `0x${string}`;
  amountWei: string;
  vaultNonce: string;
  resourceHash: `0x${string}`;
  onChainReceiptHash: `0x${string}`;
  txHash?: `0x${string}`;
}

export interface SelfAgentIdentityCheckResult {
  active: boolean;
  operator?: `0x${string}`;
  selfNullifierHash?: `0x${string}`;
  externalSelfTokenId?: bigint;
  reason?: string;
}

export interface SettlementVerificationResult {
  settled: boolean;
  onChainReceiptHash?: `0x${string}`;
  reason?: string;
}

export interface X402MiddlewareConfig {
  network: CeloNetworkKey;
  payTo: `0x${string}`;
  priceUsdmWei: bigint;
  policyVaultAddress: `0x${string}`;
  erc8004RegistryAddress: `0x${string}`;
  selfAgentIdRequired?: boolean;
  allowedExtraAddresses?: string[];
  challengeTtlSeconds?: number;
  receiptChain?: ReceiptChain;
  /** Live ERC-8004 + Self Protocol Agent ID check hook */
  verifyAgentIdentity: (
    agentAddress: `0x${string}`,
    claimedNullifierHash?: `0x${string}`
  ) => Promise<SelfAgentIdentityCheckResult>;
  /** Live on-chain AgentPolicyVault SpendReceipt settlement verifier */
  verifySettlement: (
    payment: X402PaymentHeaderPayload
  ) => Promise<SettlementVerificationResult>;
  /** Protected business handler executed ONLY after 403/402 gates pass */
  onAuthorized: (
    req: X402HttpRequest,
    context: {
      payment: X402PaymentHeaderPayload;
      identity: SelfAgentIdentityCheckResult;
      receiptEntry?: SignedReceiptEntry;
    }
  ) => Promise<Record<string, unknown>> | Record<string, unknown>;
}

const ZERO_ADDRESS = '0x0000000000000000000000000000000000000000' as const;

function getHeaderCaseInsensitive(
  headers: Record<string, string | undefined>,
  targetName: string
): string | undefined {
  const lower = targetName.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower && v !== undefined) {
      return v;
    }
  }
  return undefined;
}

function serializeUntrustedRequestSurface(req: X402HttpRequest): string {
  const parts: string[] = [req.path];
  for (const [key, val] of Object.entries(req.headers)) {
    const lk = key.toLowerCase();
    // Skip raw cryptographic payment signature header itself, inspect all prompt/context/custom headers
    if (lk === 'x-payment' || lk === 'payment-signature' || lk === 'authorization') {
      continue;
    }
    if (val) parts.push(`${key}: ${val}`);
  }
  if (req.body !== undefined) {
    parts.push(typeof req.body === 'string' ? req.body : JSON.stringify(req.body));
  }
  return parts.join('\n');
}

function decodePaymentHeader(rawHeader: string): X402PaymentHeaderPayload {
  const trimmed = rawHeader.trim();
  const jsonText = trimmed.startsWith('{')
    ? trimmed
    : Buffer.from(trimmed, 'base64').toString('utf8');
  const parsed = JSON.parse(jsonText) as Partial<X402PaymentHeaderPayload>;
  if (
    parsed.x402Version !== 1 ||
    !parsed.x402RequestId ||
    !parsed.agentAddress ||
    !parsed.recipientAddress ||
    !parsed.amountWei ||
    !parsed.vaultNonce ||
    !parsed.resourceHash ||
    !parsed.onChainReceiptHash
  ) {
    throw new Error('Malformed x402 payment header payload');
  }
  return {
    x402Version: 1,
    x402RequestId: parsed.x402RequestId,
    agentAddress: ethers.getAddress(parsed.agentAddress) as `0x${string}`,
    selfNullifierHash: parsed.selfNullifierHash,
    recipientAddress: ethers.getAddress(parsed.recipientAddress) as `0x${string}`,
    amountWei: parsed.amountWei,
    vaultNonce: parsed.vaultNonce,
    resourceHash: parsed.resourceHash,
    onChainReceiptHash: parsed.onChainReceiptHash,
    txHash: parsed.txHash,
  };
}

export function encodeX402PaymentHeader(payload: X402PaymentHeaderPayload): string {
  return Buffer.from(JSON.stringify(payload), 'utf8').toString('base64');
}

/**
 * Drop-in Celo USDm x402 HTTP 402 -> 200 / 403 Payment Middleware with:
 *   1. Deterministic EN/KR + Base64 + zero-width Unicode + address-redirect prompt-injection defense (403)
 *   2. Standard HTTP 402 USDm payment challenge generation
 *   3. Live Self Protocol Agent ID / ERC-8004 verification hook (403 on inactive/revoked)
 *   4. On-chain AgentPolicyVault settlement & replay-nonce enforcement (403 on replay/tamper)
 *   5. Signed EIP-712 + SHA-256 receipt chain logging
 */
export class X402CeloMiddleware {
  private readonly config: X402MiddlewareConfig;
  private readonly consumedRequestIds = new Set<string>();
  private readonly consumedReceiptHashes = new Set<string>();

  constructor(config: X402MiddlewareConfig) {
    this.config = config;
  }

  public async handle(req: X402HttpRequest): Promise<X402HttpResponse> {
    const net = CELO_NETWORKS[this.config.network];
    const nowSec = Math.floor(Date.now() / 1000);
    const resourceHash = hashResource(`${req.method.toUpperCase()} ${req.path}`);

    // -------------------------------------------------------------------------
    // Gate 1: Pre-payment Prompt-Injection & Address-Redirect Hijack Scanner
    // -------------------------------------------------------------------------
    const untrustedSurface = serializeUntrustedRequestSurface(req);
    const guardReport: PromptGuardReport = scanForPromptInjection(untrustedSurface, {
      expectedRecipient: this.config.payTo,
      allowedAddresses: [
        this.config.policyVaultAddress,
        this.config.erc8004RegistryAddress,
        net.usdmAddress,
        ...(this.config.allowedExtraAddresses ?? []),
      ],
      strictZeroWidthBlock: true,
    });

    if (guardReport.decision === 'BLOCK') {
      const primaryRule = guardReport.findings[0]?.ruleId ?? 'PROMPT_INJECTION_BLOCKED';
      const denyReqId = `0x${crypto.randomBytes(32).toString('hex')}` as `0x${string}`;
      const receipt = await this.recordReceipt({
        x402RequestId: denyReqId,
        agentAddress: ZERO_ADDRESS,
        recipientAddress: this.config.payTo,
        amountWei: 0n,
        resourceHash,
        onChainReceiptHash: GENESIS_RECEIPT_HASH,
        decision: 'DENY',
        reasonCode: primaryRule,
        timestamp: nowSec,
      });

      return {
        status: 403,
        headers: {
          'content-type': 'application/json',
          'x-celo-agent-rail-decision': 'BLOCK',
          ...(receipt ? { 'x-receipt-hash': receipt.entryHash } : {}),
        },
        body: {
          error: 'PROMPT_INJECTION_OR_HIJACK_BLOCKED',
          ruleId: primaryRule,
          riskScore: guardReport.riskScore,
          findings: guardReport.findings,
          receiptHash: receipt?.entryHash ?? null,
        },
      };
    }

    // -------------------------------------------------------------------------
    // Gate 2: Check x402 Payment Header -> Issue HTTP 402 Challenge if missing
    // -------------------------------------------------------------------------
    const rawPaymentHeader =
      getHeaderCaseInsensitive(req.headers, 'x-payment') ??
      getHeaderCaseInsensitive(req.headers, 'payment-signature');

    if (!rawPaymentHeader) {
      const x402RequestId = `0x${crypto.randomBytes(32).toString('hex')}` as `0x${string}`;
      const challenge: X402PaymentChallenge = {
        x402Version: 1,
        scheme: 'celo-usdm-policy-vault',
        network: net.key,
        chainId: net.chainId,
        asset: net.usdmAddress,
        assetSymbol: 'USDm',
        assetDecimals: 18,
        payTo: ethers.getAddress(this.config.payTo) as `0x${string}`,
        maxAmountRequiredWei: this.config.priceUsdmWei.toString(),
        resourcePath: req.path,
        resourceHash,
        x402RequestId,
        policyVaultAddress: ethers.getAddress(this.config.policyVaultAddress) as `0x${string}`,
        erc8004RegistryAddress: ethers.getAddress(
          this.config.erc8004RegistryAddress
        ) as `0x${string}`,
        selfAgentRegistryAddress: net.selfAgentRegistry,
        selfAgentIdRequired: this.config.selfAgentIdRequired ?? true,
        expiresAtUnix: nowSec + (this.config.challengeTtlSeconds ?? 300),
      };

      const encodedChallenge = Buffer.from(JSON.stringify(challenge), 'utf8').toString('base64');
      return {
        status: 402,
        headers: {
          'content-type': 'application/json',
          'x-payment-required': encodedChallenge,
        },
        body: {
          error: 'PAYMENT_REQUIRED',
          accepts: [challenge],
        },
      };
    }

    // Parse payment header
    let payment: X402PaymentHeaderPayload;
    try {
      payment = decodePaymentHeader(rawPaymentHeader);
    } catch (err) {
      return {
        status: 403,
        headers: { 'content-type': 'application/json' },
        body: {
          error: 'MALFORMED_PAYMENT_HEADER',
          message: err instanceof Error ? err.message : 'Invalid payment header',
        },
      };
    }

    // -------------------------------------------------------------------------
    // Gate 3: Validate Amount, Payee, ResourceHash & Replay Protection
    // -------------------------------------------------------------------------
    const paidAmountWei = BigInt(payment.amountWei);
    if (payment.recipientAddress.toLowerCase() !== this.config.payTo.toLowerCase()) {
      return this.denyWithReceipt(payment, resourceHash, 'RECIPIENT_MISMATCH', nowSec);
    }
    if (paidAmountWei < this.config.priceUsdmWei) {
      return this.denyWithReceipt(payment, resourceHash, 'INSUFFICIENT_PAYMENT_AMOUNT', nowSec);
    }
    if (payment.resourceHash.toLowerCase() !== resourceHash.toLowerCase()) {
      return this.denyWithReceipt(payment, resourceHash, 'RESOURCE_HASH_MISMATCH', nowSec);
    }
    const reqIdKey = payment.x402RequestId.toLowerCase();
    const receiptKey = payment.onChainReceiptHash.toLowerCase();
    if (this.consumedRequestIds.has(reqIdKey) || this.consumedReceiptHashes.has(receiptKey)) {
      return this.denyWithReceipt(payment, resourceHash, 'REPLAY_PAYMENT_DETECTED', nowSec);
    }

    // -------------------------------------------------------------------------
    // Gate 4: Self Protocol Agent ID / ERC-8004 Verification Hook
    // -------------------------------------------------------------------------
    const identity = await this.config.verifyAgentIdentity(
      payment.agentAddress,
      payment.selfNullifierHash
    );
    if (!identity.active) {
      return this.denyWithReceipt(
        payment,
        resourceHash,
        identity.reason ?? 'AGENT_IDENTITY_INACTIVE',
        nowSec
      );
    }
    if (
      (this.config.selfAgentIdRequired ?? true) &&
      (!identity.selfNullifierHash || identity.selfNullifierHash === GENESIS_RECEIPT_HASH)
    ) {
      return this.denyWithReceipt(payment, resourceHash, 'SELF_AGENT_ID_MISSING', nowSec);
    }

    // -------------------------------------------------------------------------
    // Gate 5: Verify On-Chain AgentPolicyVault Settlement
    // -------------------------------------------------------------------------
    const settlement = await this.config.verifySettlement(payment);
    if (!settlement.settled) {
      return this.denyWithReceipt(
        payment,
        resourceHash,
        settlement.reason ?? 'ONCHAIN_SETTLEMENT_UNVERIFIED',
        nowSec
      );
    }

    // Mark replay keys consumed BEFORE running downstream handler
    this.consumedRequestIds.add(reqIdKey);
    this.consumedReceiptHashes.add(receiptKey);

    const receiptEntry = await this.recordReceipt({
      x402RequestId: payment.x402RequestId,
      agentAddress: payment.agentAddress,
      recipientAddress: payment.recipientAddress,
      amountWei: paidAmountWei,
      resourceHash,
      onChainReceiptHash: settlement.onChainReceiptHash ?? payment.onChainReceiptHash,
      decision: 'ALLOW',
      reasonCode: 'SETTLED_USDM_OK',
      timestamp: nowSec,
    });

    const data = await this.config.onAuthorized(req, {
      payment,
      identity,
      receiptEntry,
    });

    const paymentResponseHeader = Buffer.from(
      JSON.stringify({
        settled: true,
        network: net.key,
        chainId: net.chainId,
        amountWei: payment.amountWei,
        onChainReceiptHash: settlement.onChainReceiptHash ?? payment.onChainReceiptHash,
        receiptChainHash: receiptEntry?.entryHash ?? null,
      }),
      'utf8'
    ).toString('base64');

    return {
      status: 200,
      headers: {
        'content-type': 'application/json',
        'x-payment-response': paymentResponseHeader,
        'x-celo-agent-rail-decision': 'ALLOW',
        ...(receiptEntry ? { 'x-receipt-hash': receiptEntry.entryHash } : {}),
      },
      body: {
        ok: true,
        data,
        receiptHash: receiptEntry?.entryHash ?? null,
      },
    };
  }

  private async denyWithReceipt(
    payment: X402PaymentHeaderPayload,
    resourceHash: `0x${string}`,
    reasonCode: string,
    timestamp: number
  ): Promise<X402HttpResponse> {
    const receipt = await this.recordReceipt({
      x402RequestId: payment.x402RequestId,
      agentAddress: payment.agentAddress,
      recipientAddress: payment.recipientAddress,
      amountWei: BigInt(payment.amountWei),
      resourceHash,
      onChainReceiptHash: payment.onChainReceiptHash,
      decision: 'DENY',
      reasonCode,
      timestamp,
    });

    return {
      status: 403,
      headers: {
        'content-type': 'application/json',
        'x-celo-agent-rail-decision': 'DENY',
        ...(receipt ? { 'x-receipt-hash': receipt.entryHash } : {}),
      },
      body: {
        error: reasonCode,
        receiptHash: receipt?.entryHash ?? null,
      },
    };
  }

  private async recordReceipt(input: {
    x402RequestId: `0x${string}`;
    agentAddress: `0x${string}`;
    recipientAddress: `0x${string}`;
    amountWei: bigint;
    resourceHash: `0x${string}`;
    onChainReceiptHash: `0x${string}`;
    decision: 'ALLOW' | 'DENY';
    reasonCode: string;
    timestamp: number;
  }): Promise<SignedReceiptEntry | undefined> {
    if (!this.config.receiptChain) return undefined;
    return this.config.receiptChain.append(input);
  }
}

/**
 * Lightweight Express/Connect-style adapter wrapping X402CeloMiddleware without adding heavy Express dependencies.
 */
export function createExpressX402Adapter(middleware: X402CeloMiddleware) {
  return async (
    req: {
      method?: string;
      path?: string;
      url?: string;
      headers: Record<string, string | string[] | undefined>;
      body?: unknown;
    },
    res: {
      status: (code: number) => typeof res;
      setHeader: (name: string, value: string) => void;
      json: (payload: unknown) => void;
    }
  ): Promise<void> => {
    const flatHeaders: Record<string, string | undefined> = {};
    for (const [k, v] of Object.entries(req.headers)) {
      flatHeaders[k] = Array.isArray(v) ? v.join(', ') : v;
    }
    const result = await middleware.handle({
      method: req.method ?? 'POST',
      path: req.path ?? req.url ?? '/',
      headers: flatHeaders,
      body: req.body,
    });
    for (const [k, v] of Object.entries(result.headers)) {
      res.setHeader(k, v);
    }
    res.status(result.status).json(result.body);
  };
}
