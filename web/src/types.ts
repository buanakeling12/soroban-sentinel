export interface Finding {
  rule_id: string;
  title: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  file: string;
  line: number;
  function: string;
  snippet: string;
  explanation: string;
  autofix_diff: string;
}

export interface SentinelReport {
  schema_version: string;
  tool_version: string;
  scanned_at: string;
  target: {
    project_name: string;
    files_scanned: number;
    source_sha256: string;
  };
  summary: {
    security_score: number;
    grade: string;
    passed: boolean;
    counts: { critical: number; high: number; medium: number };
  };
  findings: Finding[];
  attestation: {
    network: string;
    rpc_url: string;
    registry_contract_id: string;
    tx_hash: string | null;
  };
}
