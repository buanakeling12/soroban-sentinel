import {
  Address,
  Contract,
  Networks,
  TransactionBuilder,
  Account,
  nativeToScVal,
  scValToNative,
  rpc,
} from '@stellar/stellar-sdk';

const TESTNET_RPC = 'https://soroban-testnet.stellar.org';
// Dummy source account standar untuk read-only simulation Soroban RPC
const SIM_SOURCE = 'GAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAWHF';

// Hex string -> bytes tanpa Buffer (Buffer itu Node-only, dashboard jalan di browser).
function hexToBytes(hex: string): Uint8Array {
  const clean = hex.replace(/^0x/, '');
  const bytes = new Uint8Array(clean.length / 2);
  for (let i = 0; i < bytes.length; i++) {
    bytes[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return bytes;
}

export interface OnChainAuditRecord {
  auditor: string;
  score: number;
  critical_count: number;
  high_count: number;
  medium_count: number;
  ledger_seq: number;
  report_uri: string;
}

export async function verifyAuditOnTestnet(
  registryContractId: string,
  codeHashHex: string,
): Promise<OnChainAuditRecord | null> {
  const server = new rpc.Server(TESTNET_RPC);
  const contract = new Contract(registryContractId);
  const hashBytes = hexToBytes(codeHashHex);

  const tx = new TransactionBuilder(new Account(SIM_SOURCE, '0'), {
    fee: '100',
    networkPassphrase: Networks.TESTNET,
  })
    .addOperation(
      contract.call('get_audit', nativeToScVal(hashBytes, { type: 'bytes' })),
    )
    .setTimeout(30)
    .build();

  const sim = await server.simulateTransaction(tx);
  if (rpc.Api.isSimulationError(sim) || !sim.result) {
    return null;
  }
  const decoded = scValToNative(sim.result.retval);
  return decoded ? (decoded as OnChainAuditRecord) : null;
}
