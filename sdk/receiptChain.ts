import crypto from 'node:crypto';
import { ethers } from 'ethers';

export const GENESIS_RECEIPT_HASH =
  '0x0000000000000000000000000000000000000000000000000000000000000000' as const;

export interface ReceiptDomainConfig {
  name: string;
  version: string;
  chainId: number;
  verifyingContract: `0x${string}`;
}

export const EIP712_RECEIPT_TYPES: Record<string, ethers.TypedDataField[]> = {
  CeloAgentReceipt: [
    { name: 'sequence', type: 'uint256' },
    { name: 'prevHash', type: 'bytes32' },
    { name: 'x402RequestId', type: 'bytes32' },
    { name: 'agentAddress', type: 'address' },
    { name: 'recipientAddress', type: 'address' },
    { name: 'amountWei', type: 'uint256' },
    { name: 'resourceHash', type: 'bytes32' },
    { name: 'onChainReceiptHash', type: 'bytes32' },
    { name: 'decision', type: 'string' },
    { name: 'reasonCode', type: 'string' },
    { name: 'timestamp', type: 'uint64' },
  ],
};

export interface ReceiptPayloadInput {
  x402RequestId: `0x${string}`;
  agentAddress: `0x${string}`;
  recipientAddress: `0x${string}`;
  amountWei: bigint;
  resourceHash: `0x${string}`;
  onChainReceiptHash: `0x${string}`;
  decision: 'ALLOW' | 'DENY';
  reasonCode: string;
  timestamp: number;
}

export interface SignedReceiptEntry {
  sequence: number;
  prevHash: `0x${string}`;
  x402RequestId: `0x${string}`;
  agentAddress: `0x${string}`;
  recipientAddress: `0x${string}`;
  amountWei: string;
  resourceHash: `0x${string}`;
  onChainReceiptHash: `0x${string}`;
  decision: 'ALLOW' | 'DENY';
  reasonCode: string;
  timestamp: number;
  signerAddress: `0x${string}`;
  eip712Signature: `0x${string}`;
  entryHash: `0x${string}`;
}

export interface ChainVerificationResult {
  valid: boolean;
  checkedCount: number;
  firstErrorIndex: number | null;
  errors: string[];
}

function computeCanonicalEntryHash(
  entryWithoutHash: Omit<SignedReceiptEntry, 'entryHash'>
): `0x${string}` {
  const canonical = JSON.stringify({
    sequence: entryWithoutHash.sequence,
    prevHash: entryWithoutHash.prevHash.toLowerCase(),
    x402RequestId: entryWithoutHash.x402RequestId.toLowerCase(),
    agentAddress: entryWithoutHash.agentAddress.toLowerCase(),
    recipientAddress: entryWithoutHash.recipientAddress.toLowerCase(),
    amountWei: entryWithoutHash.amountWei,
    resourceHash: entryWithoutHash.resourceHash.toLowerCase(),
    onChainReceiptHash: entryWithoutHash.onChainReceiptHash.toLowerCase(),
    decision: entryWithoutHash.decision,
    reasonCode: entryWithoutHash.reasonCode,
    timestamp: entryWithoutHash.timestamp,
    signerAddress: entryWithoutHash.signerAddress.toLowerCase(),
    eip712Signature: entryWithoutHash.eip712Signature.toLowerCase(),
  });
  const digest = crypto.createHash('sha256').update(canonical, 'utf8').digest('hex');
  return `0x${digest}`;
}

function toTypedValue(entry: {
  sequence: number;
  prevHash: `0x${string}`;
  x402RequestId: `0x${string}`;
  agentAddress: `0x${string}`;
  recipientAddress: `0x${string}`;
  amountWei: string;
  resourceHash: `0x${string}`;
  onChainReceiptHash: `0x${string}`;
  decision: 'ALLOW' | 'DENY';
  reasonCode: string;
  timestamp: number;
}): Record<string, unknown> {
  return {
    sequence: BigInt(entry.sequence),
    prevHash: entry.prevHash,
    x402RequestId: entry.x402RequestId,
    agentAddress: ethers.getAddress(entry.agentAddress),
    recipientAddress: ethers.getAddress(entry.recipientAddress),
    amountWei: BigInt(entry.amountWei),
    resourceHash: entry.resourceHash,
    onChainReceiptHash: entry.onChainReceiptHash,
    decision: entry.decision,
    reasonCode: entry.reasonCode,
    timestamp: BigInt(entry.timestamp),
  };
}

/**
 * Append-only SHA-256 + EIP-712 cryptographically signed receipt chain for x402 agent settlements and denials.
 */
export class ReceiptChain {
  private readonly entries: SignedReceiptEntry[] = [];
  private readonly signer: ethers.HDNodeWallet | ethers.Wallet;
  public readonly domain: ReceiptDomainConfig;

  constructor(signer: ethers.HDNodeWallet | ethers.Wallet, domain: ReceiptDomainConfig) {
    this.signer = signer;
    this.domain = domain;
  }

  public get length(): number {
    return this.entries.length;
  }

  public get headHash(): `0x${string}` {
    if (this.entries.length === 0) return GENESIS_RECEIPT_HASH;
    return this.entries[this.entries.length - 1].entryHash;
  }

  public getEntries(): SignedReceiptEntry[] {
    return this.entries.map((e) => ({ ...e }));
  }

  public async append(input: ReceiptPayloadInput): Promise<SignedReceiptEntry> {
    const sequence = this.entries.length;
    const prevHash = this.headHash;

    const unsigned = {
      sequence,
      prevHash,
      x402RequestId: input.x402RequestId,
      agentAddress: ethers.getAddress(input.agentAddress) as `0x${string}`,
      recipientAddress: ethers.getAddress(input.recipientAddress) as `0x${string}`,
      amountWei: input.amountWei.toString(),
      resourceHash: input.resourceHash,
      onChainReceiptHash: input.onChainReceiptHash,
      decision: input.decision,
      reasonCode: input.reasonCode,
      timestamp: input.timestamp,
      signerAddress: ethers.getAddress(this.signer.address) as `0x${string}`,
    };

    const eip712Signature = (await this.signer.signTypedData(
      this.domain,
      EIP712_RECEIPT_TYPES,
      toTypedValue(unsigned)
    )) as `0x${string}`;

    const withSig = { ...unsigned, eip712Signature };
    const entryHash = computeCanonicalEntryHash(withSig);
    const fullEntry: SignedReceiptEntry = { ...withSig, entryHash };
    this.entries.push(fullEntry);
    return { ...fullEntry };
  }
}

/**
 * Independently verifies an entire SHA-256 hash-linked + EIP-712 signed receipt chain.
 * Detects any single-byte mutation, sequence gap, link break, or forged signature.
 */
export function verifyReceiptChain(
  entries: SignedReceiptEntry[],
  domain: ReceiptDomainConfig,
  expectedSigner?: string
): ChainVerificationResult {
  const errors: string[] = [];
  let firstErrorIndex: number | null = null;
  let expectedPrev: `0x${string}` = GENESIS_RECEIPT_HASH;

  const normalizedExpectedSigner = expectedSigner
    ? ethers.getAddress(expectedSigner).toLowerCase()
    : null;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    const markError = (msg: string): void => {
      if (firstErrorIndex === null) firstErrorIndex = i;
      errors.push(`Entry[${i}]: ${msg}`);
    };

    if (entry.sequence !== i) {
      markError(`Sequence mismatch: expected ${i}, got ${entry.sequence}`);
    }

    if (entry.prevHash.toLowerCase() !== expectedPrev.toLowerCase()) {
      markError(`Hash-link mismatch: expected prevHash ${expectedPrev}, got ${entry.prevHash}`);
    }

    const { entryHash, ...withoutHash } = entry;
    const recomputedHash = computeCanonicalEntryHash(withoutHash);
    if (entryHash.toLowerCase() !== recomputedHash.toLowerCase()) {
      markError(`SHA-256 entryHash mismatch: stored ${entryHash}, recomputed ${recomputedHash}`);
    }

    try {
      const recovered = ethers.verifyTypedData(
        domain,
        EIP712_RECEIPT_TYPES,
        toTypedValue(entry),
        entry.eip712Signature
      );
      if (recovered.toLowerCase() !== entry.signerAddress.toLowerCase()) {
        markError(
          `EIP-712 signer mismatch: recovered ${recovered}, claimed ${entry.signerAddress}`
        );
      }
      if (normalizedExpectedSigner && recovered.toLowerCase() !== normalizedExpectedSigner) {
        markError(
          `Unexpected EIP-712 signer: recovered ${recovered}, expected ${expectedSigner}`
        );
      }
    } catch (err) {
      markError(
        `Invalid EIP-712 signature: ${err instanceof Error ? err.message : String(err)}`
      );
    }

    expectedPrev = entry.entryHash;
  }

  return {
    valid: errors.length === 0,
    checkedCount: entries.length,
    firstErrorIndex,
    errors,
  };
}
