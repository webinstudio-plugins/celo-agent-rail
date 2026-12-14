import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';
import { CELO_NETWORKS, type CeloNetworkKey } from '../sdk/celoConfig.js';
import type { CompiledContractArtifact } from './compile.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolveProjectRoot(): string {
  const candidates = [
    path.resolve(__dirname, '..'),
    path.resolve(__dirname, '../..'),
    process.cwd(),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'artifacts')) || fs.existsSync(path.join(dir, 'contracts'))) {
      return dir;
    }
  }
  return candidates[0];
}

const ROOT_DIR = resolveProjectRoot();
const ARTIFACTS_DIR = path.join(ROOT_DIR, 'artifacts');
const DEPLOYMENTS_DIR = path.join(ROOT_DIR, 'deployments');

function loadArtifact(name: string): CompiledContractArtifact {
  const filePath = path.join(ARTIFACTS_DIR, `${name}.json`);
  if (!fs.existsSync(filePath)) {
    throw new Error(`Missing artifact ${filePath}. Run "npm run compile" first.`);
  }
  return JSON.parse(fs.readFileSync(filePath, 'utf8')) as CompiledContractArtifact;
}

function parseNetworkArg(argv: string[]): CeloNetworkKey {
  const idx = argv.indexOf('--network');
  const raw = idx >= 0 ? argv[idx + 1] : 'sepolia';
  if (raw === 'mainnet' || raw === 'sepolia') {
    return raw;
  }
  throw new Error(`Unsupported --network "${raw}". Expected "sepolia" or "mainnet".`);
}

function loadEnvFile(): void {
  const envPath = path.join(ROOT_DIR, '.env');
  if (!fs.existsSync(envPath)) return;
  const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eqIdx = trimmed.indexOf('=');
    if (eqIdx === -1) continue;
    const key = trimmed.slice(0, eqIdx).trim();
    const value = trimmed.slice(eqIdx + 1).trim();
    if (!(key in process.env)) {
      process.env[key] = value;
    }
  }
}

async function main(): Promise<void> {
  loadEnvFile();
  const networkKey = parseNetworkArg(process.argv.slice(2));
  const net = CELO_NETWORKS[networkKey];
  const dryRun = process.argv.includes('--dry-run');

  const rpcUrl =
    networkKey === 'mainnet'
      ? process.env.CELO_MAINNET_RPC_URL || net.rpcUrl
      : process.env.CELO_SEPOLIA_RPC_URL || net.rpcUrl;
  const usdmAddress = process.env.USDM_TOKEN_ADDRESS || net.usdmAddress;
  const selfRegistry = process.env.SELF_AGENT_REGISTRY_ADDRESS || net.selfAgentRegistry;
  const erc8004Registry = net.erc8004IdentityRegistry;

  const registryArtifact = loadArtifact('AgentRegistryERC8004');
  const vaultArtifact = loadArtifact('AgentPolicyVault');
  const escrowArtifact = loadArtifact('AgentMilestoneEscrow');

  console.log(`\n=== CeloAgentRail Deployment (${net.name}, chainId=${net.chainId}) ===`);
  console.log(`RPC URL:                ${rpcUrl}`);
  console.log(`USDm Token (18 dec):    ${usdmAddress}`);
  console.log(`SelfAgentRegistry:      ${selfRegistry}`);
  console.log(`ERC-8004 Identity Base: ${erc8004Registry}`);

  if (dryRun) {
    console.log('\n[DRY-RUN] Artifacts verified and constructor parameters prepared.');
    console.log(`  AgentRegistryERC8004 bytecode: ${registryArtifact.bytecodeSizeBytes} bytes`);
    console.log(`  AgentPolicyVault bytecode:     ${vaultArtifact.bytecodeSizeBytes} bytes`);
    console.log(`  AgentMilestoneEscrow bytecode: ${escrowArtifact.bytecodeSizeBytes} bytes`);
    console.log('[DRY-RUN] No transactions broadcast.');
    return;
  }

  const privateKey = process.env.DEPLOYER_PRIVATE_KEY;
  if (!privateKey || /^0x0+$/.test(privateKey)) {
    throw new Error(
      'DEPLOYER_PRIVATE_KEY is not set in environment or .env. Copy .env.example to .env and fund with CELO gas first.'
    );
  }

  const provider = new ethers.JsonRpcProvider(rpcUrl, net.chainId);
  const wallet = new ethers.Wallet(privateKey, provider);
  const balance = await provider.getBalance(wallet.address);

  console.log(`Deployer Address:       ${wallet.address}`);
  console.log(`Deployer CELO Balance:  ${ethers.formatEther(balance)} CELO`);
  if (balance === 0n) {
    throw new Error(`Deployer ${wallet.address} has 0 CELO on ${net.name}.`);
  }

  const maxAgentsPerNullifier = 10n;
  console.log('\n1/3 Deploying AgentRegistryERC8004...');
  const registryFactory = new ethers.ContractFactory(
    registryArtifact.abi as ethers.InterfaceAbi,
    registryArtifact.bytecode,
    wallet
  );
  const registryContract = await registryFactory.deploy(
    selfRegistry,
    erc8004Registry,
    maxAgentsPerNullifier
  );
  await registryContract.waitForDeployment();
  const registryAddr = await registryContract.getAddress();
  const registryTxHash = registryContract.deploymentTransaction()?.hash ?? '';
  console.log(`  Deployed: ${registryAddr} (tx: ${registryTxHash})`);

  console.log('2/3 Deploying AgentPolicyVault...');
  const vaultFactory = new ethers.ContractFactory(
    vaultArtifact.abi as ethers.InterfaceAbi,
    vaultArtifact.bytecode,
    wallet
  );
  const vaultContract = await vaultFactory.deploy(usdmAddress, registryAddr);
  await vaultContract.waitForDeployment();
  const vaultAddr = await vaultContract.getAddress();
  const vaultTxHash = vaultContract.deploymentTransaction()?.hash ?? '';
  console.log(`  Deployed: ${vaultAddr} (tx: ${vaultTxHash})`);

  console.log('3/3 Deploying AgentMilestoneEscrow...');
  const escrowFactory = new ethers.ContractFactory(
    escrowArtifact.abi as ethers.InterfaceAbi,
    escrowArtifact.bytecode,
    wallet
  );
  const escrowContract = await escrowFactory.deploy(usdmAddress, registryAddr);
  await escrowContract.waitForDeployment();
  const escrowAddr = await escrowContract.getAddress();
  const escrowTxHash = escrowContract.deploymentTransaction()?.hash ?? '';
  console.log(`  Deployed: ${escrowAddr} (tx: ${escrowTxHash})`);

  fs.mkdirSync(DEPLOYMENTS_DIR, { recursive: true });
  const record = {
    network: net.name,
    chainId: net.chainId,
    deployedAt: new Date().toISOString(),
    deployer: wallet.address,
    usdmAddress,
    canonicalSelfRegistry: selfRegistry,
    canonicalErc8004Registry: erc8004Registry,
    contracts: {
      AgentRegistryERC8004: { address: registryAddr, txHash: registryTxHash },
      AgentPolicyVault: { address: vaultAddr, txHash: vaultTxHash },
      AgentMilestoneEscrow: { address: escrowAddr, txHash: escrowTxHash },
    },
    explorerBaseUrl: net.explorerUrl,
  };

  const outFile = path.join(DEPLOYMENTS_DIR, `${networkKey}.json`);
  fs.writeFileSync(outFile, JSON.stringify(record, null, 2), 'utf8');
  console.log(`\nSaved deployment manifest to ${outFile}`);
}

main().catch((err: unknown) => {
  console.error('Deployment failed:', err instanceof Error ? err.message : String(err));
  process.exit(1);
});
