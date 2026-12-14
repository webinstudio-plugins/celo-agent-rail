import { describe, expect, it } from 'vitest';
import { ethers } from 'ethers';
import { compileContracts } from '../scripts/compile.js';
import { CELO_NETWORKS, hashResource, parseUsdmToWei } from '../sdk/celoConfig.js';
import { EvmRevertError, LocalCeloEvm, loadCompiledArtifact } from '../sdk/localEvm.js';

const ADMIN = '0x1111111111111111111111111111111111111111';
const OPERATOR = '0x2222222222222222222222222222222222222222';
const OPERATOR_B = '0x2222222222222222222222222222222222222229';
const AGENT_1 = '0x3333333333333333333333333333333333333331';
const AGENT_2 = '0x3333333333333333333333333333333333333332';
const AGENT_3 = '0x3333333333333333333333333333333333333333';
const MERCHANT_OK = '0x4444444444444444444444444444444444444441';
const MERCHANT_BLOCKED = '0x4444444444444444444444444444444444444449';
const WORKER = '0x5555555555555555555555555555555555555555';
const ARBITER = '0x6666666666666666666666666666666666666666';
const ZERO = '0x0000000000000000000000000000000000000000';
const ZERO_B32 = '0x0000000000000000000000000000000000000000000000000000000000000000';

async function expectRevert(promise: Promise<unknown>, expectedErrorName: string): Promise<void> {
  try {
    await promise;
    throw new Error(`Expected EVM revert "${expectedErrorName}", but transaction succeeded`);
  } catch (err) {
    expect(err).toBeInstanceOf(EvmRevertError);
    expect((err as EvmRevertError).errorName).toBe(expectedErrorName);
  }
}

async function deployFullStack(maxAgentsPerNullifier: bigint = 2n) {
  const evm = await LocalCeloEvm.create(CELO_NETWORKS.mainnet.chainId);
  const { contract: usdm } = await evm.deploy('MockUSDm', ADMIN);
  const { contract: registry } = await evm.deploy('AgentRegistryERC8004', ADMIN, [
    CELO_NETWORKS.mainnet.selfAgentRegistry,
    CELO_NETWORKS.mainnet.erc8004IdentityRegistry,
    maxAgentsPerNullifier,
  ]);
  const { contract: vault } = await evm.deploy('AgentPolicyVault', ADMIN, [
    usdm.address,
    registry.address,
  ]);
  const { contract: escrow } = await evm.deploy('AgentMilestoneEscrow', ADMIN, [
    usdm.address,
    registry.address,
  ]);
  return { evm, usdm, registry, vault, escrow };
}

describe('Real solc 0.8.24 Compilation & Artifacts Verification', () => {
  it('compiles all core Solidity 0.8.24 contracts with 0 errors, 0 warnings, and EIP-170 compliance', () => {
    const summary = compileContracts(true);
    expect(summary.errorsCount).toBe(0);
    expect(summary.warningsCount).toBe(0);
    expect(summary.compilerVersion).toContain('0.8.24');

    for (const name of ['AgentRegistryERC8004', 'AgentPolicyVault', 'AgentMilestoneEscrow']) {
      const artifact = loadCompiledArtifact(name);
      expect(artifact.bytecode.startsWith('0x')).toBe(true);
      expect(artifact.bytecodeSizeBytes).toBeGreaterThan(500);
      expect(artifact.deployedBytecodeSizeBytes).toBeLessThanOrEqual(24576);
      expect(artifact.abi.length).toBeGreaterThan(10);
    }
  });
});

describe('AgentRegistryERC8004 (Real @ethereumjs/evm Execution)', () => {
  it('registers agents bound to Self Protocol nullifier, enforces sybil cap, supports pause & permanent revocation', async () => {
    const { registry } = await deployFullStack(2n);
    const nullifier = ethers.keccak256(ethers.toUtf8Bytes('self-proof-juhan-01'));

    // Input validation reverts
    await expectRevert(
      registry.send(OPERATOR, 'registerAgent', [ZERO, nullifier, 1n, 'ipfs://a']),
      'ZeroAddress'
    );
    await expectRevert(
      registry.send(OPERATOR, 'registerAgent', [AGENT_1, ZERO_B32, 1n, 'ipfs://a']),
      'InvalidNullifierHash'
    );
    await expectRevert(
      registry.send(OPERATOR, 'registerAgent', [AGENT_1, nullifier, 1n, '']),
      'EmptyCapabilityUri'
    );

    // Register 2 agents under same human nullifier (cap=2)
    const reg1 = await registry.send(OPERATOR, 'registerAgent', [
      AGENT_1,
      nullifier,
      80041n,
      'ipfs://agent-1',
    ]);
    expect(reg1.decoded[0]).toBe(1n);
    expect(reg1.logs.some((l) => l.name === 'AgentRegistered')).toBe(true);
    expect((await registry.read('isAgentActive', [AGENT_1]))[0]).toBe(true);

    await registry.send(OPERATOR, 'registerAgent', [AGENT_2, nullifier, 80042n, 'ipfs://agent-2']);

    // Duplicate registration blocked
    await expectRevert(
      registry.send(OPERATOR, 'registerAgent', [AGENT_1, nullifier, 80043n, 'ipfs://dup']),
      'AgentAlreadyRegistered'
    );

    // Sybil cap reached (3rd agent for same Self nullifier reverts)
    await expectRevert(
      registry.send(OPERATOR, 'registerAgent', [AGENT_3, nullifier, 80043n, 'ipfs://sybil']),
      'NullifierAgentCapReached'
    );

    // Unauthorized operator cannot modify or revoke
    await expectRevert(
      registry.send(OPERATOR_B, 'setAgentActive', [AGENT_1, false]),
      'UnauthorizedOperator'
    );

    // Pause -> inactive -> resume -> active
    await registry.send(OPERATOR, 'setAgentActive', [AGENT_1, false]);
    expect((await registry.read('isAgentActive', [AGENT_1]))[0]).toBe(false);
    await registry.send(OPERATOR, 'setAgentActive', [AGENT_1, true]);
    expect((await registry.read('isAgentActive', [AGENT_1]))[0]).toBe(true);

    // Authorized attester records ERC-8004 reputation attestation
    const evidence = ethers.keccak256(ethers.toUtf8Bytes('verified-settlement-proof'));
    await registry.send(ADMIN, 'recordAttestation', [AGENT_1, evidence, 15]);
    const recAfterAttest = (await registry.read('getAgentRecord', [AGENT_1]))[0];
    expect(recAfterAttest.reputationScore).toBe(15n);
    expect(recAfterAttest.attestationCount).toBe(1n);

    // Permanent revocation frees nullifier slot and cannot be undone
    const reasonHash = ethers.keccak256(ethers.toUtf8Bytes('key-rotated'));
    await registry.send(OPERATOR, 'revokeAgent', [AGENT_1, reasonHash]);
    expect((await registry.read('isAgentActive', [AGENT_1]))[0]).toBe(false);

    await expectRevert(
      registry.send(OPERATOR, 'setAgentActive', [AGENT_1, true]),
      'AgentPermanentlyRevoked'
    );

    // Because AGENT_1 was revoked, AGENT_3 can now register under the same nullifier cap
    await registry.send(OPERATOR, 'registerAgent', [AGENT_3, nullifier, 80043n, 'ipfs://agent-3']);
    expect((await registry.read('isAgentActive', [AGENT_3]))[0]).toBe(true);
  });
});

describe('AgentPolicyVault (Real @ethereumjs/evm Execution)', () => {
  it('enforces per-tx cap, true rolling 24h cap across boundary, allowlist, replay nonce, emergency freeze, and ERC-8004 revocation', async () => {
    const { evm, usdm, registry, vault } = await deployFullStack(5n);
    const nullifier = ethers.keccak256(ethers.toUtf8Bytes('self-proof-vault-test'));

    await registry.send(OPERATOR, 'registerAgent', [AGENT_1, nullifier, 101n, 'ipfs://vault-agent']);
    await usdm.send(ADMIN, 'mint', [OPERATOR, parseUsdmToWei('200')]);
    await usdm.send(OPERATOR, 'approve', [vault.address, parseUsdmToWei('100')]);
    await vault.send(OPERATOR, 'fundAgent', [AGENT_1, parseUsdmToWei('100')]);

    // Configure perTxCap=10 USDm, rolling24hCap=15 USDm, allowlistEnforced=true
    await vault.send(OPERATOR, 'configurePolicy', [
      AGENT_1,
      parseUsdmToWei('10'),
      parseUsdmToWei('15'),
      true,
    ]);
    await vault.send(OPERATOR, 'setRecipientAllowlist', [AGENT_1, MERCHANT_OK, true]);

    const resHash = hashResource('POST /v1/inference');
    const reqId = (n: number) => ethers.keccak256(ethers.toUtf8Bytes(`x402-req-${n}`));

    // 1. Per-tx cap exceeded (10.000000000000000001 USDm > 10 USDm)
    await expectRevert(
      vault.send(AGENT_1, 'executeSpend', [
        MERCHANT_OK,
        parseUsdmToWei('10') + 1n,
        0n,
        resHash,
        reqId(1),
      ]),
      'PerTxCapExceeded'
    );

    // 2. Non-allowlisted recipient blocked
    await expectRevert(
      vault.send(AGENT_1, 'executeSpend', [
        MERCHANT_BLOCKED,
        parseUsdmToWei('1'),
        0n,
        resHash,
        reqId(2),
      ]),
      'RecipientNotAllowlisted'
    );

    // 3. Valid spend #0: 9 USDm at T=0
    const spend0 = await vault.send(AGENT_1, 'executeSpend', [
      MERCHANT_OK,
      parseUsdmToWei('9'),
      0n,
      resHash,
      reqId(3),
    ]);
    const spendReceiptLog = spend0.logs.find((l) => l.name === 'SpendReceipt');
    expect(spendReceiptLog).toBeDefined();
    expect(spendReceiptLog?.args.receiptHash).toBe(spend0.decoded[0]);
    expect(spendReceiptLog?.args.amount).toBe(parseUsdmToWei('9'));
    expect((await usdm.read('balanceOf', [MERCHANT_OK]))[0]).toBe(parseUsdmToWei('9'));

    // 4. Replay of nonce 0 blocked
    await expectRevert(
      vault.send(AGENT_1, 'executeSpend', [
        MERCHANT_OK,
        parseUsdmToWei('1'),
        0n,
        resHash,
        reqId(4),
      ]),
      'InvalidNonce'
    );

    // 5. Rolling 24h cap test across hour 23 boundary: advance 23 hours -> 9 USDm is STILL in rolling 24h window!
    evm.advanceTime(23 * 3600);
    expect((await vault.read('getRolling24hSpent', [AGENT_1]))[0]).toBe(parseUsdmToWei('9'));
    // Attempting 7 USDm (9 + 7 = 16 > 15 cap) MUST revert
    await expectRevert(
      vault.send(AGENT_1, 'executeSpend', [
        MERCHANT_OK,
        parseUsdmToWei('7'),
        1n,
        resHash,
        reqId(5),
      ]),
      'Rolling24hCapExceeded'
    );

    // 6 USDm (9 + 6 = 15 == exact cap) succeeds at hour 23
    await vault.send(AGENT_1, 'executeSpend', [
      MERCHANT_OK,
      parseUsdmToWei('6'),
      1n,
      resHash,
      reqId(6),
    ]);
    expect((await vault.read('getRolling24hSpent', [AGENT_1]))[0]).toBe(parseUsdmToWei('15'));

    // Advance 1 more hour (now 24h past spend #0): spend #0 (9 USDm) rolls off, leaving only 6 USDm from hour 23!
    evm.advanceTime(3600);
    expect((await vault.read('getRolling24hSpent', [AGENT_1]))[0]).toBe(parseUsdmToWei('6'));
    expect((await vault.read('getRemaining24hAllowance', [AGENT_1]))[0]).toBe(parseUsdmToWei('9'));

    // 6. Emergency Freeze immediately blocks spend
    await vault.send(OPERATOR, 'setEmergencyFreeze', [AGENT_1, true]);
    await expectRevert(
      vault.send(AGENT_1, 'executeSpend', [
        MERCHANT_OK,
        parseUsdmToWei('1'),
        2n,
        resHash,
        reqId(7),
      ]),
      'VaultFrozen'
    );
    await vault.send(OPERATOR, 'setEmergencyFreeze', [AGENT_1, false]);

    // 7. ERC-8004 Permanent Revocation immediately blocks spend on the Vault!
    await registry.send(OPERATOR, 'revokeAgent', [
      AGENT_1,
      ethers.keccak256(ethers.toUtf8Bytes('compromised-agent-key')),
    ]);
    await expectRevert(
      vault.send(AGENT_1, 'executeSpend', [
        MERCHANT_OK,
        parseUsdmToWei('1'),
        2n,
        resHash,
        reqId(8),
      ]),
      'AgentIdentityInactive'
    );

    // 8. Non-custodial operator guarantee: non-operator CANNOT withdraw, while true operator recovers 100% even after revocation!
    await expectRevert(
      vault.send(OPERATOR_B, 'withdrawOperatorFunds', [AGENT_1, OPERATOR_B, parseUsdmToWei('1')]),
      'UnauthorizedOperator'
    );
    const vaultBalanceBefore = (await vault.read('getVaultPolicy', [AGENT_1]))[0].balance;
    expect(vaultBalanceBefore).toBe(parseUsdmToWei('85'));
    await vault.send(OPERATOR, 'withdrawOperatorFunds', [AGENT_1, OPERATOR, parseUsdmToWei('85')]);
    expect((await usdm.read('balanceOf', [vault.address]))[0]).toBe(0n);
    expect((await vault.read('totalVaultedUsdm'))[0]).toBe(0n);
  });

  it('supports batch allowlist updates and rejects invalid cap configurations', async () => {
    const { registry, vault } = await deployFullStack(5n);
    const nullifier = ethers.keccak256(ethers.toUtf8Bytes('self-proof-batch'));
    await registry.send(OPERATOR, 'registerAgent', [AGENT_1, nullifier, 102n, 'ipfs://batch']);

    await expectRevert(
      vault.send(OPERATOR, 'configurePolicy', [
        AGENT_1,
        parseUsdmToWei('20'),
        parseUsdmToWei('10'),
        true,
      ]),
      'InvalidPolicyCaps'
    );

    await vault.send(OPERATOR, 'batchSetRecipientAllowlist', [
      AGENT_1,
      [MERCHANT_OK, MERCHANT_BLOCKED],
      [true, false],
    ]);
    expect((await vault.read('isRecipientAllowlisted', [AGENT_1, MERCHANT_OK]))[0]).toBe(true);
    expect((await vault.read('isRecipientAllowlisted', [AGENT_1, MERCHANT_BLOCKED]))[0]).toBe(
      false
    );
  });
});

describe('AgentMilestoneEscrow (Real @ethereumjs/evm Execution)', () => {
  it('enforces hash-locked delivery, anti-ghosting timeout release, delivery timeout refund, and 1-wei arbiter split conservation', async () => {
    const { evm, usdm, registry, escrow } = await deployFullStack(5n);
    const nullifier = ethers.keccak256(ethers.toUtf8Bytes('self-proof-escrow'));
    await registry.send(OPERATOR, 'registerAgent', [WORKER, nullifier, 201n, 'ipfs://worker']);

    await usdm.send(ADMIN, 'mint', [OPERATOR, parseUsdmToWei('100')]);
    await usdm.send(OPERATOR, 'approve', [escrow.address, parseUsdmToWei('100')]);

    // --- Scenario 1: Hash-lock verification + Anti-Ghosting Timeout Release (odd wei) ---
    const oddAmount1 = 7_777_777_777_777_777_777n;
    const secret1 = ethers.keccak256(ethers.toUtf8Bytes('deliverable-secret-1'));
    const wrongSecret = ethers.keccak256(ethers.toUtf8Bytes('wrong-secret'));
    const hashLock1 = ethers.keccak256(secret1);

    await escrow.send(OPERATOR, 'createEscrow', [
      WORKER,
      ARBITER,
      oddAmount1,
      hashLock1,
      evm.timestamp + 3600n,
      7200n,
      true,
    ]);

    // Wrong preimage rejected
    await expectRevert(
      escrow.send(WORKER, 'submitDeliverable', [1n, wrongSecret, 'ipfs://bad']),
      'DeliverableHashMismatch'
    );

    // Valid preimage accepted
    await escrow.send(WORKER, 'submitDeliverable', [1n, secret1, 'ipfs://deliverable-1']);

    // Premature anti-ghosting claim rejected
    await expectRevert(
      escrow.send(WORKER, 'claimAntiGhostingRelease', [1n]),
      'ReviewWindowNotElapsed'
    );

    // Advance past 7200s review window -> anti-ghosting releases 100% to worker
    evm.advanceTime(7200);
    await escrow.send(WORKER, 'claimAntiGhostingRelease', [1n]);
    expect((await usdm.read('balanceOf', [WORKER]))[0]).toBe(oddAmount1);
    expect((await escrow.read('verifyConservation', [1n]))[0]).toBe(true);

    // --- Scenario 2: Dispute + Exact 1-wei Arbiter Split (0 dust) ---
    const oddAmount2 = 1_000_000_000_000_000_001n;
    const secret2 = ethers.keccak256(ethers.toUtf8Bytes('deliverable-secret-2'));
    const hashLock2 = ethers.keccak256(secret2);
    await escrow.send(OPERATOR, 'createEscrow', [
      WORKER,
      ARBITER,
      oddAmount2,
      hashLock2,
      evm.timestamp + 3600n,
      7200n,
      true,
    ]);
    await escrow.send(WORKER, 'submitDeliverable', [2n, secret2, 'ipfs://deliverable-2']);
    await escrow.send(OPERATOR, 'openDispute', [
      2n,
      ethers.keccak256(ethers.toUtf8Bytes('partial-completion')),
    ]);

    // Non-arbiter cannot resolve
    await expectRevert(
      escrow.send(OPERATOR, 'resolveDispute', [2n, 100n, ZERO_B32]),
      'UnauthorizedCaller'
    );

    const workerShare = 333_333_333_333_333_334n;
    const expectedPayerRefund = oddAmount2 - workerShare; // 666_666_666_666_666_667n
    const operatorBalBefore = (await usdm.read('balanceOf', [OPERATOR]))[0] as bigint;
    const workerBalBefore = (await usdm.read('balanceOf', [WORKER]))[0] as bigint;

    await escrow.send(ARBITER, 'resolveDispute', [
      2n,
      workerShare,
      ethers.keccak256(ethers.toUtf8Bytes('arbiter-ruling-33-67')),
    ]);

    expect((await usdm.read('balanceOf', [WORKER]))[0]).toBe(workerBalBefore + workerShare);
    expect((await usdm.read('balanceOf', [OPERATOR]))[0]).toBe(
      operatorBalBefore + expectedPayerRefund
    );
    expect((await escrow.read('verifyConservation', [2n]))[0]).toBe(true);

    // --- Scenario 3: Missed delivery deadline -> 100% payer refund ---
    const amount3 = parseUsdmToWei('5');
    await escrow.send(OPERATOR, 'createEscrow', [
      WORKER,
      ARBITER,
      amount3,
      hashLock2,
      evm.timestamp + 1800n,
      3600n,
      false,
    ]);
    await expectRevert(
      escrow.send(OPERATOR, 'claimDeliveryTimeoutRefund', [3n]),
      'DeliveryDeadlineNotReached'
    );
    evm.advanceTime(1801);
    const opBalPreRefund = (await usdm.read('balanceOf', [OPERATOR]))[0] as bigint;
    await escrow.send(OPERATOR, 'claimDeliveryTimeoutRefund', [3n]);
    expect((await usdm.read('balanceOf', [OPERATOR]))[0]).toBe(opBalPreRefund + amount3);
    expect((await escrow.read('verifyConservation', [3n]))[0]).toBe(true);

    // Global 0-wei dust invariant across entire escrow contract!
    expect((await escrow.read('totalEscrowedUsdm'))[0]).toBe(0n);
    expect((await usdm.read('balanceOf', [escrow.address]))[0]).toBe(0n);
  });

  it('supports immediate payer approveAndRelease and blocks unregistered worker when requireRegisteredWorker is true', async () => {
    const { evm, usdm, registry, escrow } = await deployFullStack(5n);
    const nullifier = ethers.keccak256(ethers.toUtf8Bytes('self-proof-happy'));
    await registry.send(OPERATOR, 'registerAgent', [WORKER, nullifier, 202n, 'ipfs://worker-2']);

    await usdm.send(ADMIN, 'mint', [OPERATOR, parseUsdmToWei('25')]);
    await usdm.send(OPERATOR, 'approve', [escrow.address, parseUsdmToWei('25')]);

    const secret = ethers.keccak256(ethers.toUtf8Bytes('happy-deliverable'));
    const hashLock = ethers.keccak256(secret);

    // Unregistered worker blocked when requireRegisteredWorker = true
    await expectRevert(
      escrow.send(OPERATOR, 'createEscrow', [
        AGENT_3,
        ARBITER,
        parseUsdmToWei('5'),
        hashLock,
        evm.timestamp + 3600n,
        3600n,
        true,
      ]),
      'WorkerAgentInactive'
    );

    // Registered worker succeeds + immediate payer approval releases 100%
    const amount = parseUsdmToWei('12.345678901234567891');
    await escrow.send(OPERATOR, 'createEscrow', [
      WORKER,
      ARBITER,
      amount,
      hashLock,
      evm.timestamp + 3600n,
      3600n,
      true,
    ]);
    await escrow.send(WORKER, 'submitDeliverable', [1n, secret, 'ipfs://happy-proof']);
    await escrow.send(OPERATOR, 'approveAndRelease', [1n]);

    expect((await usdm.read('balanceOf', [WORKER]))[0]).toBe(amount);
    expect((await escrow.read('verifyConservation', [1n]))[0]).toBe(true);
    expect((await escrow.read('totalEscrowedUsdm'))[0]).toBe(0n);
  });
});
