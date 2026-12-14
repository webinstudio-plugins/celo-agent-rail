import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';
import solc from 'solc';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

function resolveProjectRoot(): string {
  const candidates = [
    path.resolve(__dirname, '..'),
    path.resolve(__dirname, '../..'),
    process.cwd(),
  ];
  for (const dir of candidates) {
    if (fs.existsSync(path.join(dir, 'contracts'))) {
      return dir;
    }
  }
  return candidates[0];
}

const ROOT_DIR = resolveProjectRoot();
const CONTRACTS_DIR = path.join(ROOT_DIR, 'contracts');
const ARTIFACTS_DIR = path.join(ROOT_DIR, 'artifacts');

export interface CompiledContractArtifact {
  contractName: string;
  sourceName: string;
  compilerVersion: string;
  evmVersion: string;
  optimizer: { enabled: boolean; runs: number };
  abi: unknown[];
  bytecode: `0x${string}`;
  deployedBytecode: `0x${string}`;
  bytecodeSizeBytes: number;
  deployedBytecodeSizeBytes: number;
  bytecodeSha256: string;
}

export interface CompilationSummary {
  compilerVersion: string;
  evmVersion: string;
  warningsCount: number;
  errorsCount: number;
  contracts: Record<string, {
    sourceName: string;
    bytecodeSizeBytes: number;
    deployedBytecodeSizeBytes: number;
    abiEntryCount: number;
    bytecodeSha256: string;
  }>;
}

function walkSolidityFiles(dir: string, baseDir: string = dir): string[] {
  const results: string[] = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const fullPath = path.join(dir, entry.name);
    if (entry.isDirectory()) {
      results.push(...walkSolidityFiles(fullPath, baseDir));
    } else if (entry.isFile() && entry.name.endsWith('.sol')) {
      const rel = path.relative(baseDir, fullPath).split(path.sep).join('/');
      results.push(rel);
    }
  }
  return results.sort();
}

export function compileContracts(writeArtifacts: boolean = true): CompilationSummary {
  const solFiles = walkSolidityFiles(CONTRACTS_DIR);
  if (solFiles.length === 0) {
    throw new Error(`No Solidity files found in ${CONTRACTS_DIR}`);
  }

  const sources: Record<string, { content: string }> = {};
  for (const relPath of solFiles) {
    const absPath = path.join(CONTRACTS_DIR, relPath);
    sources[relPath] = { content: fs.readFileSync(absPath, 'utf8') };
  }

  const evmVersion = 'shanghai';
  const optimizer = { enabled: true, runs: 200 };

  const standardInput = {
    language: 'Solidity',
    sources,
    settings: {
      evmVersion,
      optimizer,
      outputSelection: {
        '*': {
          '*': ['abi', 'evm.bytecode.object', 'evm.deployedBytecode.object', 'metadata'],
        },
      },
    },
  };

  const rawOutput = solc.compile(JSON.stringify(standardInput));
  const parsed = JSON.parse(rawOutput) as {
    errors?: Array<{ severity: string; formattedMessage: string; message: string }>;
    contracts?: Record<
      string,
      Record<
        string,
        {
          abi: unknown[];
          evm: {
            bytecode: { object: string };
            deployedBytecode: { object: string };
          };
        }
      >
    >;
  };

  const diagnostics = parsed.errors ?? [];
  const errors = diagnostics.filter((d) => d.severity === 'error');
  const warnings = diagnostics.filter((d) => d.severity !== 'error');

  if (errors.length > 0) {
    const formatted = errors.map((e) => e.formattedMessage).join('\n');
    throw new Error(`Solidity compilation failed with ${errors.length} error(s):\n${formatted}`);
  }

  if (warnings.length > 0) {
    const formatted = warnings.map((w) => w.formattedMessage).join('\n');
    throw new Error(`Solidity compilation produced ${warnings.length} warning(s) (strict 0-warning policy):\n${formatted}`);
  }

  if (writeArtifacts) {
    fs.mkdirSync(ARTIFACTS_DIR, { recursive: true });
  }

  const compilerVersion = solc.version();
  const summaryContracts: CompilationSummary['contracts'] = {};
  const compiledContracts = parsed.contracts ?? {};

  for (const [sourceName, contractMap] of Object.entries(compiledContracts)) {
    for (const [contractName, output] of Object.entries(contractMap)) {
      const creationHex = output.evm?.bytecode?.object ?? '';
      const deployedHex = output.evm?.deployedBytecode?.object ?? '';
      // Skip pure interfaces / abstract contracts with empty bytecode
      if (creationHex.length === 0) {
        continue;
      }

      const bytecode = `0x${creationHex}` as `0x${string}`;
      const deployedBytecode = `0x${deployedHex}` as `0x${string}`;
      const bytecodeSizeBytes = creationHex.length / 2;
      const deployedBytecodeSizeBytes = deployedHex.length / 2;
      const bytecodeSha256 = crypto
        .createHash('sha256')
        .update(Buffer.from(deployedHex, 'hex'))
        .digest('hex');

      // Enforce EIP-170 contract size limit (24,576 bytes)
      if (deployedBytecodeSizeBytes > 24576) {
        throw new Error(
          `Contract ${contractName} exceeds EIP-170 24,576-byte limit (${deployedBytecodeSizeBytes} bytes)`
        );
      }

      const artifact: CompiledContractArtifact = {
        contractName,
        sourceName,
        compilerVersion,
        evmVersion,
        optimizer,
        abi: output.abi,
        bytecode,
        deployedBytecode,
        bytecodeSizeBytes,
        deployedBytecodeSizeBytes,
        bytecodeSha256,
      };

      if (writeArtifacts) {
        fs.writeFileSync(
          path.join(ARTIFACTS_DIR, `${contractName}.json`),
          JSON.stringify(artifact, null, 2),
          'utf8'
        );
      }

      summaryContracts[contractName] = {
        sourceName,
        bytecodeSizeBytes,
        deployedBytecodeSizeBytes,
        abiEntryCount: output.abi.length,
        bytecodeSha256,
      };
    }
  }

  const summary: CompilationSummary = {
    compilerVersion,
    evmVersion,
    warningsCount: warnings.length,
    errorsCount: errors.length,
    contracts: summaryContracts,
  };

  if (writeArtifacts) {
    fs.writeFileSync(
      path.join(ARTIFACTS_DIR, 'manifest.json'),
      JSON.stringify(summary, null, 2),
      'utf8'
    );
  }

  return summary;
}

const isDirectExecution =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === path.resolve(__filename);

if (isDirectExecution) {
  const summary = compileContracts(true);
  console.log(`Compiled with solc ${summary.compilerVersion} (evmVersion=${summary.evmVersion})`);
  console.log(`Errors: ${summary.errorsCount} | Warnings: ${summary.warningsCount}`);
  for (const [name, info] of Object.entries(summary.contracts)) {
    console.log(
      `  - ${name} (${info.sourceName}): init=${info.bytecodeSizeBytes}B, runtime=${info.deployedBytecodeSizeBytes}B (EIP-170 <=24576B), abiEntries=${info.abiEntryCount}`
    );
  }
}
