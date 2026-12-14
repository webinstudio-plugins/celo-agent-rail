# CeloAgentRail

**Non-Custodial Celo `USDm` Agent Spend-Policy Vault, ERC-8004 / Self Protocol Agent ID Registry, Hash-Locked Milestone Escrow & `x402` HTTP Payment Middleware**

> Built by **WebinStudio (`웹인스튜디오`)** · MIT Licensed · Built for the **Celo AI & Agent Economy** (`USDm` · `ERC-8004` · `Self Protocol` · `x402`)

---

## Why CeloAgentRail?

Autonomous AI agents transacting over HTTP (`x402`) on Celo need deterministic, on-chain financial guardrails before humans and enterprises will fund agent wallets with real `USDm` (Mento Dollar, formerly `cUSD`):

1. **Identity & Accountability (`AgentRegistryERC8004.sol`):** Binds every autonomous agent wallet to a verified human/entity operator, a **Self Protocol ZK nullifier hash** (sybil-capped per human proof), an optional canonical `SelfAgentRegistry` / ERC-8004 NFT token ID, capability metadata URI, reputation attestations, and instant permanent revocation.
2. **Non-Custodial Spend Guardrails (`AgentPolicyVault.sol`):** Holds `USDm` (18 decimals, exact integer wei) with per-transaction caps, a **true rolling 24-hour window** (24 circular hourly buckets in O(1) bounded gas — blocking midnight boundary double-spends), recipient allowlists, monotonic replay nonces, operator emergency freeze, live ERC-8004 revocation gating, and immutable `SpendReceipt` events. Operators can withdraw unused `USDm` at any time — even when frozen or after agent revocation.
3. **Agent-to-Agent & Agent-to-Human Settlement (`AgentMilestoneEscrow.sol`):** Hash-locked (`keccak256` deliverable preimage) and arbiter-protected `USDm` milestone escrow with **exact 1-wei integer conservation (`0` dust)** across approvals, anti-ghosting timeout releases, missed-delivery refunds, and arbiter dispute splits.
4. **Drop-In `x402` Payment & Prompt-Injection Firewall (`@webinstudio/celo-agent-rail`):** Express/Fetch HTTP `402 -> 200 / 403` middleware featuring a deterministic **EN/KR + Base64 + zero-width/bidi Unicode + address-redirect hijack scanner** and a tamper-evident **EIP-712 + SHA-256** signed receipt chain.

---

## Architecture

```
Autonomous AI Agent (HTTP Client)
        │
        ▼
┌────────────────────────────────────────────────────────────────────┐
│  X402CeloMiddleware (sdk/x402CeloMiddleware.ts)                    │
│   1. PromptGuard (EN/KR + Base64 + Unicode + Address Redirect) ──► 403
│   2. Missing X-PAYMENT Header ───────────────────────────────────► 402 USDm Challenge
│   3. Self Agent ID / ERC-8004 Live Check ────────────────────────► 403 if Inactive/Revoked
│   4. On-Chain SpendReceipt & Replay Nonce Verification ──────────► 403 on Replay/Tamper
│   5. EIP-712 + SHA-256 ReceiptChain Log ─────────────────────────► 200 OK + X-PAYMENT-RESPONSE
└────────────────────────────────────────────────────────────────────┘
        │                                       │
        ▼                                       ▼
┌──────────────────────────────┐     ┌────────────────────────────────┐
│ AgentPolicyVault.sol (Celo)  │────►│ AgentRegistryERC8004.sol       │
│ • Per-Tx & Rolling 24h Caps  │     │ • Operator + Self ZK Nullifier │
│ • Allowlist + Nonce + Freeze │     │ • Canonical SelfAgentRegistry  │
│ • Exact USDm (18-dec) CEI    │     │ • Instant Permanent Revocation │
└──────────────────────────────┘     └────────────────────────────────┘
                                                ▲
┌──────────────────────────────┐                │
│ AgentMilestoneEscrow.sol     │────────────────┘
│ • Hash-Locked Preimage Proof │
│ • Anti-Ghosting Release      │
│ • Arbiter Split (0-wei dust) │
└──────────────────────────────┘
```

---

## Verified Contract Compilation Metrics (`solc 0.8.24`)

Compiled with `solc 0.8.24+commit.e11b9ed9.Emscripten.clang` (`evmVersion=shanghai`, optimizer enabled, `runs=200`, **`0` errors, `0` warnings**):

| Contract | Source | Init Code | Runtime Code | EIP-170 Headroom (`<=24,576B`) | ABI Entries | Deploy Gas (EVM) |
| :--- | :--- | ---: | ---: | ---: | ---: | ---: |
| `AgentRegistryERC8004` | `contracts/AgentRegistryERC8004.sol` | `6,592 B` | `6,297 B` | `25.6%` used | `50` | `1,349,699` |
| `AgentPolicyVault` | `contracts/AgentPolicyVault.sol` | `6,875 B` | `6,556 B` | `26.7%` used | `40` | `1,335,277` |
| `AgentMilestoneEscrow` | `contracts/AgentMilestoneEscrow.sol` | `8,030 B` | `7,721 B` | `31.4%` used | `43` | `1,590,607` |

### Verified Local EVM & SDK Benchmarks (`@ethereumjs/evm@10.1.3`, Celo `chainId=42220`)

| Benchmark | Measured Metric |
| :--- | :--- |
| **PromptGuard Scanner** (500 mixed EN/KR/Base64/Unicode/Redirect payloads) | **`p50 = 3 µs`** · **`p95 = 13 µs`** · **`p99 = 82 µs`** (`400/400` attacks blocked, `0` false positives) |
| **EIP-712 + SHA-256 ReceiptChain Signing** (40 entries) | **`p50 = 1.177 ms`** · **`p95 = 6.162 ms`** · Full 40-entry verify: **`72.742 ms`** |
| **`AgentPolicyVault.executeSpend`** (25 consecutive real EVM spends) | Cold gas: **`177,438`** · Warm steady-state gas: **`22,453`** · Exec **`p50 = 3.168 ms`** |
| **`AgentMilestoneEscrow.claimAntiGhostingRelease`** (real EVM) | **`50,928`** gas · **`0` wei dust** (`3333333333333333333 wei` exact conservation) |

---

## Canonical 2026 Celo Network Configuration

> Note: Legacy Celo Alfajores (`44787`) has been retired. Active testnet is **Celo Sepolia (`11142220`)**.

| Contract / Endpoint | Celo Mainnet (`42220`) | Celo Sepolia (`11142220`) |
| :--- | :--- | :--- |
| **Mento Dollar (`USDm`, 18 dec)** | `0x765DE816845861e75A25fCA122bb6898B8B1282a` | `0xdE9e4C3ce781b4bA68120d6261cbad65ce0aB00b` |
| **Self Protocol `SelfAgentRegistry`** | `0xaC3DF9ABf80d0F5c020C06B04Cced27763355944` | `0x043DaCac8b0771DD5b444bCC88f2f8BBDBEdd379` |
| **ERC-8004 Identity Registry** | `0x8004A169FB4a3325136EB29fA0ceB6D2e539a432` | `0x8004A818BFB912233c491871b3d84c89A494BD9e` |
| **RPC Endpoint (Forno)** | `https://forno.celo.org` | `https://forno.celo-sepolia.celo-testnet.org` |
| **Block Explorer** | `https://celoscan.io` | `https://celo-sepolia.blockscout.com` |

---

## Quickstart

```bash
# 1. Install dependencies
npm install

# 2. Compile Solidity 0.8.24 contracts -> artifacts/ and build TypeScript SDK -> dist/
npm run build

# 3. Run full real-EVM + x402 SDK + CLI Vitest verification suite
npm test

# 4. Run CLI commands (append --json for machine-readable output)
node dist/sdk/cli.js compile-check
node dist/sdk/cli.js simulate
node dist/sdk/cli.js verify-chain
node dist/sdk/cli.js benchmark --iterations 500
```

## Deploy to Celo Sepolia or Celo Mainnet

```bash
cp .env.example .env
# Edit .env with your funded DEPLOYER_PRIVATE_KEY

# Verify constructor params & bytecode without broadcasting
node dist/scripts/deploy-celo.js --network sepolia --dry-run
node dist/scripts/deploy-celo.js --network mainnet --dry-run

# Live deployment
npm run deploy:sepolia
npm run deploy:mainnet
```

---

## SDK Usage Example (`x402` Middleware)

```ts
import {
  X402CeloMiddleware,
  createExpressX402Adapter,
  parseUsdmToWei,
} from '@webinstudio/celo-agent-rail';

const middleware = new X402CeloMiddleware({
  network: 'mainnet',
  payTo: '0x4444444444444444444444444444444444444444',
  priceUsdmWei: parseUsdmToWei('0.25'),
  policyVaultAddress: '0xYourDeployedAgentPolicyVault',
  erc8004RegistryAddress: '0xYourDeployedAgentRegistryERC8004',
  selfAgentIdRequired: true,
  verifyAgentIdentity: async (agentAddress) => {
    // Query AgentRegistryERC8004.isAgentActive(agentAddress) + SelfAgentRegistry on Celo
    return { active: true, selfNullifierHash: '0x...' };
  },
  verifySettlement: async (payment) => {
    // Verify SpendReceipt event on Celo Mainnet
    return { settled: true, onChainReceiptHash: payment.onChainReceiptHash };
  },
  onAuthorized: async (_req, ctx) => ({
    status: 'paid',
    agent: ctx.payment.agentAddress,
  }),
});

export const expressRouteHandler = createExpressX402Adapter(middleware);
```

---

## License

MIT License — Copyright (c) 2026 **WebinStudio** (`웹인스튜디오`, Juhan Lee).
