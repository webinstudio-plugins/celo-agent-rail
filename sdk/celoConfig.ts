import { ethers } from 'ethers';

export type CeloNetworkKey = 'mainnet' | 'sepolia';

export interface CeloNetworkConfig {
  key: CeloNetworkKey;
  name: string;
  chainId: number;
  rpcUrl: string;
  explorerUrl: string;
  nativeSymbol: 'CELO';
  usdmSymbol: 'USDm';
  usdmDecimals: 18;
  /** Canonical Mento Dollar (USDm, formerly cUSD) ERC-20 address */
  usdmAddress: `0x${string}`;
  /** Legacy cUSD address where distinct on testnet */
  legacyCusdAddress: `0x${string}`;
  /** Canonical Self Protocol SelfAgentRegistry (ERC-8004 + ZK Proof-of-Human) */
  selfAgentRegistry: `0x${string}`;
  /** Canonical base ERC-8004 Identity Registry on Celo */
  erc8004IdentityRegistry: `0x${string}`;
  /** Canonical base ERC-8004 Reputation Registry on Celo */
  erc8004ReputationRegistry: `0x${string}`;
}

export const CELO_NETWORKS: Record<CeloNetworkKey, CeloNetworkConfig> = {
  mainnet: {
    key: 'mainnet',
    name: 'Celo Mainnet',
    chainId: 42220,
    rpcUrl: 'https://forno.celo.org',
    explorerUrl: 'https://celoscan.io',
    nativeSymbol: 'CELO',
    usdmSymbol: 'USDm',
    usdmDecimals: 18,
    usdmAddress: '0x765DE816845861e75A25fCA122bb6898B8B1282a',
    legacyCusdAddress: '0x765DE816845861e75A25fCA122bb6898B8B1282a',
    selfAgentRegistry: '0xaC3DF9ABf80d0F5c020C06B04Cced27763355944',
    erc8004IdentityRegistry: '0x8004A169FB4a3325136EB29fA0ceB6D2e539a432',
    erc8004ReputationRegistry: '0x8004BAa17C55a88189AE136b182e5fdA19dE9b63',
  },
  sepolia: {
    key: 'sepolia',
    name: 'Celo Sepolia Testnet',
    chainId: 11142220,
    rpcUrl: 'https://forno.celo-sepolia.celo-testnet.org',
    explorerUrl: 'https://celo-sepolia.blockscout.com',
    nativeSymbol: 'CELO',
    usdmSymbol: 'USDm',
    usdmDecimals: 18,
    usdmAddress: '0xdE9e4C3ce781b4bA68120d6261cbad65ce0aB00b',
    legacyCusdAddress: '0xEF4d55D6dE8e8d73232827Cd1e9b2F2dBb45bC80',
    selfAgentRegistry: '0x043DaCac8b0771DD5b444bCC88f2f8BBDBEdd379',
    erc8004IdentityRegistry: '0x8004A818BFB912233c491871b3d84c89A494BD9e',
    erc8004ReputationRegistry: '0x8004B663056A597Dffe9eCcC1965A193B7388713',
  },
};

export const USDM_DECIMALS = 18;
export const ONE_USDM_WEI = 10n ** 18n;

/**
 * Exact decimal string -> 18-decimal USDm integer wei parser (zero floating-point arithmetic).
 */
export function parseUsdmToWei(amountDecimal: string): bigint {
  const trimmed = amountDecimal.trim();
  if (!/^\d+(\.\d{1,18})?$/.test(trimmed)) {
    throw new Error(`Invalid USDm decimal amount "${amountDecimal}" (expected non-negative decimal up to 18 places)`);
  }
  return ethers.parseUnits(trimmed, USDM_DECIMALS);
}

/**
 * Exact 18-decimal integer wei -> USDm decimal string formatter.
 */
export function formatWeiToUsdm(amountWei: bigint): string {
  return ethers.formatUnits(amountWei, USDM_DECIMALS);
}

/**
 * Computes deterministic Keccak-256 digest of a resource identifier or payload.
 */
export function hashResource(resource: string): `0x${string}` {
  return ethers.keccak256(ethers.toUtf8Bytes(resource)) as `0x${string}`;
}
