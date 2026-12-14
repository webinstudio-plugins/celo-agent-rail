# CeloAgentRail — Local Build, Verification & Audit Report

> **Timestamp:** 2026-12-14  
> **Workspace:** `C:\Users\user\Desktop\work\수익실행_202612\celo-prezenti-frontier-15k`  
> **Author / Applicant:** `웹인스튜디오` (`WebinStudio`, Business Reg. `145-65-00656`, Founder Juhan Lee, South Korea)  
> **Target Grant:** Prezenti Season 3 — Frontier Pool (`https://frontier.prezenti.xyz/`, closes `2026-12-29`)

---

## 1. Execution & Resource Guard Compliance

| Guard | Configuration / Observed Execution | Status |
| :--- | :--- | :--- |
| **Native Antigravity Only** | Zero external agent CLIs invoked | PASS |
| **CPU-Only (`CUDA_VISIBLE_DEVICES=""`)** | Set explicitly in every command; RTX 5060 untouched | PASS |
| **Worker & RAM Bounds** | Vitest `--maxWorkers=2` (`pool: 'forks'`, `maxForks: 2`), lightweight pure-JS `solc` + `@ethereumjs/evm` (`< 350 MB` peak RAM) | PASS |
| **Workspace Firewall** | Modified ONLY `celo-prezenti-frontier-15k\`; zero sibling folders touched; zero GitHub pushes or online submissions | PASS |
| **Attribution Firewall** | Strictly `웹인스튜디오` / `WebinStudio` (`145-65-00656`, Juhan Lee); verified `0` prohibited entity references across all files | PASS |

---

## 2. Real Solidity Compilation Proof (`solc 0.8.24`)

- **Compiler:** `solc 0.8.24+commit.e11b9ed9.Emscripten.clang` (`npm` pinned `solc@0.8.24`)
- **Settings:** Standard JSON Input, `evmVersion: "shanghai"`, `optimizer: { enabled: true, runs: 200 }`, `viaIR: false`
- **Diagnostics:** **`0` Errors | `0` Warnings** (strict 0-warning compilation gate enforced in `scripts/compile.ts`)

| Contract | Source File | Init Bytes | Runtime Bytes | EIP-170 Limit (`24,576 B`) | ABI Entries | Runtime Bytecode SHA-256 |
| :--- | :--- | ---: | ---: | :--- | ---: | :--- |
| `AgentRegistryERC8004` | `contracts/AgentRegistryERC8004.sol` | `6,592` | `6,297` | PASS (`25.6%`) | `50` | `ae7b68483694cff6ff322aa0926161e22bdab4ea702e4983c6ed27dd22ff314c` |
| `AgentPolicyVault` | `contracts/AgentPolicyVault.sol` | `6,875` | `6,556` | PASS (`26.7%`) | `40` | `d33d0aae057418d12de810a1390dc1892952613204cd26b868df90cbcc2c91f4` |
| `AgentMilestoneEscrow` | `contracts/AgentMilestoneEscrow.sol` | `8,030` | `7,721` | PASS (`31.4%`) | `43` | `b45e3e6cfa9b1dc1c54b4b7aa0b6d2faab5aad6da085f4fd720d1437d6d765a1` |
| `SafeERC20Minimal` | `contracts/interfaces/IERC20Minimal.sol` | `135` | `85` | PASS (`0.3%`) | `2` | `bf9431025f743ae6213923a03bdc7d5914d442eae9202644798766d7c77fd12f` |
| `MockUSDm` (test mock) | `contracts/mocks/MockUSDm.sol` | `1,596` | `1,567` | PASS (`6.4%`) | `15` | `d2ae4e9d2efe89983aac2b33bebd5a01a7e338f338112af15c14802909e2536e` |

---

## 3. Real EVM Execution Environment & Test Verification

- **Local EVM Engine:** `@ethereumjs/evm@10.1.3` + `@ethereumjs/common@10.1.3` (`chainId: 42220` Celo Mainnet, `Hardfork.Shanghai`) + `@ethereumjs/statemanager@10.1.3` + `ethers@6.13.4`.
- **TypeScript Check (`tsc --noEmit`):** **`0` errors**
- **Full Build (`npm run build`):** **`0` errors** (`artifacts/*.json` + `dist/**/*.js` + `dist/**/*.d.ts`)
- **Vitest Suite (`vitest run --maxWorkers=2`):** **3 test files, `16/16` tests PASSED (`100%`)**
  - `test/contracts.evm.test.ts` (**6/6 PASS**): Real `solc 0.8.24` artifact validation; `AgentRegistryERC8004` registration/sybil cap/pause/attestation/irreversible revocation; `AgentPolicyVault` per-tx cap, **true rolling 24h cap across the hour-23 boundary**, allowlist, monotonic nonce replay block, emergency freeze, ERC-8004 revocation blocking spend, non-custodial operator withdrawal after revocation, batch allowlist; `AgentMilestoneEscrow` hash-lock preimage check, anti-ghosting timeout release on odd-wei amount (`7,777,777,777,777,777,777 wei`), arbiter dispute split on odd-wei amount (`1,000,000,000,000,000,001 wei` -> `333,333,333,333,333,334` + `666,666,666,666,666,667`, **`0` wei dust**), missed-delivery refund, happy-path `approveAndRelease`, and unregistered worker rejection.
  - `test/sdk.x402.test.ts` (**6/6 PASS**): Clean EN/KR allow; EN prompt injection/policy bypass/credential exfil block; KR instruction override/policy bypass/SOV fund-drain/address-redirect block; Base64-encoded EN & KR injection block; zero-width (`\u200B`/`\u200C`) & bidi (`\u202E`) Unicode obfuscation block; EIP-712 + SHA-256 `ReceiptChain` signing, verification, wrong-signer rejection & 1-wei tamper detection; full `X402CeloMiddleware` `402 -> 200 -> 403` (replay / prompt attack / revoked agent) wired to live local EVM contracts + Express adapter.
  - `test/cli.test.ts` (**4/4 PASS**): End-to-end execution of `compile-check`, `simulate`, `verify-chain`, and `benchmark`.

---

## 4. Measured CLI & Benchmark Results

Captured directly from compiled `node dist/sdk/cli.js` commands:

| Subsystem | Metric | Measured Result |
| :--- | :--- | :--- |
| **`cli simulate`** | Full EVM deploy + `x402` (`402 -> 200 -> 403`) + Escrow anti-ghosting (`3.333... USDm`, `0` wei dust) + ReceiptChain | **`PASS`** (`merchantReceivedUsdm: 2.5`, `contractDustWei: 0`, `receiptChain.valid: true`) |
| **`cli verify-chain`** | 5-entry EIP-712 + SHA-256 chain + 1-wei tamper clone test | **`PASS`** (`originalChainValid: true`, `tamperDetected: true`, `tamperFirstErrorIndex: 2`) |
| **PromptGuard (`benchmark --iterations 500`)** | 500 mixed EN/KR/Base64/Unicode/Redirect payloads (`400` attacks, `100` clean) | **`p50 = 3 µs`**, **`p95 = 13 µs`**, **`p99 = 82 µs`** (`400/400` blocked) |
| **ReceiptChain (`benchmark`)** | 40 EIP-712 + SHA-256 signatures + full verification | Sign **`p50 = 1.177 ms`**, **`p95 = 6.162 ms`**; Verify 40 entries = **`72.742 ms`** |
| **EVM `AgentPolicyVault.executeSpend`** | 25 consecutive real `@ethereumjs/evm` spends | Cold gas: **`177,438`** · Warm gas: **`22,453`** · Exec **`p50 = 3.168 ms`**, **`p95 = 5.706 ms`** |
| **EVM `AgentMilestoneEscrow.claimAntiGhostingRelease`** | Odd-wei hash-locked escrow release | **`50,928`** gas · **`0` wei dust** |
| **Deploy Dry-Runs (`sepolia` & `mainnet`)** | Canonical Celo Sepolia (`11142220`) & Mainnet (`42220`) `USDm` + `SelfAgentRegistry` + `ERC-8004` params | **`PASS`** (zero transactions broadcast) |

---

## 5. Honest Scope Disclosure

- All smart contracts have been **compiled with real `solc 0.8.24`** and **executed on a real EVM (`@ethereumjs/evm@10.1.3`)** locally with `100%` passing tests.
- **Live on-chain deployment to Celo Sepolia / Celo Mainnet has NOT been broadcast yet** (per strict no-online-submit / no-unfunded-private-key firewall). Follow `DEPLOY_AND_SUBMIT.md` to broadcast live deployment transactions and submit on `https://frontier.prezenti.xyz/` before `2026-12-29`.
