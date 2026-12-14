import { describe, expect, it } from 'vitest';
import {
  runBenchmark,
  runCompileCheck,
  runSimulate,
  runVerifyChain,
} from '../sdk/cli.js';

describe('CeloAgentRail CLI Commands', () => {
  it('compile-check compiles all Solidity contracts with 0 errors and 0 warnings', async () => {
    const res = await runCompileCheck();
    expect(res.ok).toBe(true);
    expect(res.data.errorsCount).toBe(0);
    expect(res.data.warningsCount).toBe(0);
  });

  it('simulate executes full EVM + x402 + PromptGuard + Escrow flow cleanly', async () => {
    const res = await runSimulate();
    expect(res.ok).toBe(true);
    const x402 = res.data.x402Flow as Record<string, unknown>;
    const escrow = res.data.milestoneEscrow as Record<string, unknown>;
    expect(x402.unpaidStatus).toBe(402);
    expect(x402.paidStatus).toBe(200);
    expect(x402.promptAttackStatus).toBe(403);
    expect(escrow.contractDustWei).toBe('0');
    expect(escrow.conservationVerified).toBe(true);
  });

  it('verify-chain proves valid receipt chain integrity and catches 1-wei tampering', async () => {
    const res = await runVerifyChain();
    expect(res.ok).toBe(true);
    expect(res.data.originalChainValid).toBe(true);
    expect(res.data.tamperDetected).toBe(true);
    expect(res.data.tamperFirstErrorIndex).toBe(2);
  });

  it('benchmark measures PromptGuard, EIP-712 chain, and real EVM spend gas/latency', async () => {
    const res = await runBenchmark(50);
    expect(res.ok).toBe(true);
    const evmBench = res.data.evmPolicyVaultSpend as Record<string, unknown>;
    expect(Number(evmBench.coldSpendGas)).toBeGreaterThan(50000);
    expect(Number(evmBench.warmSpendGas)).toBeGreaterThan(15000);
    expect(Number(evmBench.warmSpendGas)).toBeLessThan(120000);
  });
});
