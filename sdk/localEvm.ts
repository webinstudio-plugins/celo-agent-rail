import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { ethers } from 'ethers';
import { Common, Hardfork, Mainnet, createCustomCommon } from '@ethereumjs/common';
import { createEVM, type EVM } from '@ethereumjs/evm';

type EvmBlock = NonNullable<Parameters<EVM['runCall']>[0]['block']>;
import { SimpleStateManager } from '@ethereumjs/statemanager';
import {
  bytesToHex,
  createAddressFromString,
  createZeroAddress,
  hexToBytes,
} from '@ethereumjs/util';
import type { CompiledContractArtifact } from '../scripts/compile.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolveArtifactsDir(): string {
  const candidates = [
    path.resolve(__dirname, '../artifacts'),
    path.resolve(__dirname, '../../artifacts'),
    path.resolve(process.cwd(), 'artifacts'),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'manifest.json'))) {
      return dir;
    }
  }
  return candidates[0];
}

export function loadCompiledArtifact(contractName: string): CompiledContractArtifact {
  const artifactsDir = resolveArtifactsDir();
  const artifactPath = path.join(artifactsDir, `${contractName}.json`);
  if (!fs.existsSync(artifactPath)) {
    throw new Error(`Compiled artifact not found: ${artifactPath}. Run "npm run compile" first.`);
  }
  return JSON.parse(fs.readFileSync(artifactPath, 'utf8')) as CompiledContractArtifact;
}

export class EvmRevertError extends Error {
  public readonly errorName: string;
  public readonly errorArgs: readonly unknown[];
  public readonly rawReturnData: `0x${string}`;
  public readonly gasUsed: bigint;

  constructor(
    errorName: string,
    errorArgs: readonly unknown[],
    rawReturnData: `0x${string}`,
    gasUsed: bigint
  ) {
    super(`EVM reverted with ${errorName}(${errorArgs.map(String).join(', ')})`);
    this.name = 'EvmRevertError';
    this.errorName = errorName;
    this.errorArgs = errorArgs;
    this.rawReturnData = rawReturnData;
    this.gasUsed = gasUsed;
  }
}

export interface DecodedEventLog {
  address: `0x${string}`;
  name: string;
  args: ethers.Result;
}

export interface EvmCallOutcome<T = ethers.Result> {
  returnData: `0x${string}`;
  decoded: T;
  gasUsed: bigint;
  logs: DecodedEventLog[];
}

export class DeployedEvmContract {
  public readonly name: string;
  public readonly address: `0x${string}`;
  public readonly iface: ethers.Interface;
  private readonly runtime: LocalCeloEvm;

  constructor(
    runtime: LocalCeloEvm,
    name: string,
    address: `0x${string}`,
    abi: ethers.InterfaceAbi
  ) {
    this.runtime = runtime;
    this.name = name;
    this.address = ethers.getAddress(address) as `0x${string}`;
    this.iface = new ethers.Interface(abi);
  }

  public async send(
    caller: string,
    fnName: string,
    args: unknown[] = []
  ): Promise<EvmCallOutcome> {
    return this.runtime.callContract(this, caller, fnName, args, false);
  }

  public async read(
    fnName: string,
    args: unknown[] = [],
    caller: string = '0x0000000000000000000000000000000000000001'
  ): Promise<ethers.Result> {
    const out = await this.runtime.callContract(this, caller, fnName, args, true);
    return out.decoded;
  }
}

/**
 * Real in-process EthereumJS v10 EVM configured for Celo (chainId=42220, Shanghai hardfork).
 * Executes actual solc 0.8.24 compiled EVM bytecode with authentic storage slots, gas metering,
 * block.timestamp progression, event log decoding, and custom error decoding.
 */
export class LocalCeloEvm {
  public readonly evm: EVM;
  public readonly common: Common;
  public readonly chainId: number;
  private currentTimestamp: bigint;
  private currentBlockNumber: bigint;
  private readonly interfacesByAddress = new Map<string, ethers.Interface>();

  private constructor(evm: EVM, common: Common, chainId: number, initialTimestamp: bigint) {
    this.evm = evm;
    this.common = common;
    this.chainId = chainId;
    this.currentTimestamp = initialTimestamp;
    this.currentBlockNumber = 30_000_000n;
  }

  public static async create(
    chainId: number = 42220,
    initialTimestamp: bigint = 1_797_250_800n // 2026-12-14T12:20:00Z
  ): Promise<LocalCeloEvm> {
    const common = createCustomCommon({ chainId }, Mainnet, {
      hardfork: Hardfork.Shanghai,
    });
    const stateManager = new SimpleStateManager();
    const evm = await createEVM({ common, stateManager });
    return new LocalCeloEvm(evm, common, chainId, initialTimestamp);
  }

  public get timestamp(): bigint {
    return this.currentTimestamp;
  }

  public get blockNumber(): bigint {
    return this.currentBlockNumber;
  }

  public advanceTime(deltaSeconds: bigint | number): void {
    this.currentTimestamp += BigInt(deltaSeconds);
    this.currentBlockNumber += 1n;
  }

  public setTimestamp(ts: bigint | number): void {
    this.currentTimestamp = BigInt(ts);
    this.currentBlockNumber += 1n;
  }

  private buildBlock(): EvmBlock {
    return {
      header: {
        number: this.currentBlockNumber,
        coinbase: createZeroAddress(),
        timestamp: this.currentTimestamp,
        difficulty: 0n,
        prevRandao: new Uint8Array(32),
        gasLimit: 30_000_000n,
        baseFeePerGas: 1_000_000_000n,
        getBlobGasPrice: () => 1n,
      },
    };
  }

  public async deploy(
    contractName: string,
    deployer: string,
    constructorArgs: unknown[] = []
  ): Promise<{ contract: DeployedEvmContract; gasUsed: bigint }> {
    const artifact = loadCompiledArtifact(contractName);
    const iface = new ethers.Interface(artifact.abi as ethers.InterfaceAbi);
    const encodedArgs =
      constructorArgs.length > 0 ? iface.encodeDeploy(constructorArgs).slice(2) : '';
    const deployHex = `${artifact.bytecode}${encodedArgs}` as `0x${string}`;

    const callerAddr = createAddressFromString(ethers.getAddress(deployer));
    this.currentBlockNumber += 1n;

    const result = await this.evm.runCall({
      caller: callerAddr,
      origin: callerAddr,
      data: hexToBytes(deployHex),
      gasLimit: 12_000_000n,
      block: this.buildBlock(),
    });

    if (result.execResult.exceptionError || !result.createdAddress) {
      throw this.decodeRevert(
        iface,
        result.execResult.returnValue,
        result.execResult.executionGasUsed,
        result.execResult.exceptionError?.error ?? 'DEPLOY_FAILED'
      );
    }

    const deployedAddress = ethers.getAddress(result.createdAddress.toString()) as `0x${string}`;
    this.interfacesByAddress.set(deployedAddress.toLowerCase(), iface);
    const contract = new DeployedEvmContract(
      this,
      contractName,
      deployedAddress,
      artifact.abi as ethers.InterfaceAbi
    );
    return { contract, gasUsed: result.execResult.executionGasUsed };
  }

  public async callContract(
    contract: DeployedEvmContract,
    caller: string,
    fnName: string,
    args: unknown[],
    isStatic: boolean
  ): Promise<EvmCallOutcome> {
    const calldata = contract.iface.encodeFunctionData(fnName, args) as `0x${string}`;
    const callerAddr = createAddressFromString(ethers.getAddress(caller));
    const toAddr = createAddressFromString(contract.address);

    if (!isStatic) {
      this.currentBlockNumber += 1n;
    }

    const result = await this.evm.runCall({
      to: toAddr,
      caller: callerAddr,
      origin: callerAddr,
      data: hexToBytes(calldata),
      gasLimit: 8_000_000n,
      isStatic,
      block: this.buildBlock(),
    });

    if (result.execResult.exceptionError) {
      throw this.decodeRevert(
        contract.iface,
        result.execResult.returnValue,
        result.execResult.executionGasUsed,
        result.execResult.exceptionError.error
      );
    }

    const returnHex = bytesToHex(result.execResult.returnValue) as `0x${string}`;
    const fragment = contract.iface.getFunction(fnName);
    const decoded =
      fragment && fragment.outputs.length > 0 && returnHex !== '0x'
        ? contract.iface.decodeFunctionResult(fragment, returnHex)
        : (new ethers.Result() as ethers.Result);

    const decodedLogs: DecodedEventLog[] = [];
    for (const rawLog of result.execResult.logs ?? []) {
      const [addrBytes, topicBytes, dataBytes] = rawLog;
      const emitter = ethers.getAddress(bytesToHex(addrBytes)) as `0x${string}`;
      const logIface = this.interfacesByAddress.get(emitter.toLowerCase()) ?? contract.iface;
      const topics = topicBytes.map((t) => bytesToHex(t));
      const data = bytesToHex(dataBytes);
      try {
        const parsed = logIface.parseLog({ topics, data });
        if (parsed) {
          decodedLogs.push({
            address: emitter,
            name: parsed.name,
            args: parsed.args,
          });
        }
      } catch {
        // Ignore unrecognized third-party logs
      }
    }

    return {
      returnData: returnHex,
      decoded,
      gasUsed: result.execResult.executionGasUsed,
      logs: decodedLogs,
    };
  }

  private decodeRevert(
    primaryIface: ethers.Interface,
    returnValue: Uint8Array,
    gasUsed: bigint,
    fallbackName: string
  ): EvmRevertError {
    const rawHex = bytesToHex(returnValue) as `0x${string}`;
    if (returnValue.length >= 4) {
      const candidates = [primaryIface, ...this.interfacesByAddress.values()];
      for (const iface of candidates) {
        try {
          const err = iface.parseError(rawHex);
          if (err) {
            return new EvmRevertError(err.name, [...err.args], rawHex, gasUsed);
          }
        } catch {
          // Try next interface
        }
      }
    }
    return new EvmRevertError(fallbackName, [], rawHex, gasUsed);
  }
}
