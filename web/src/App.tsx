import { useRef, useState } from 'react';
import type { Finding, SentinelReport } from './types';
import {
  verifyAuditOnTestnet,
  type OnChainAuditRecord,
} from './lib/sorobanVerify';

type Filter = 'ALL' | 'CRITICAL' | 'HIGH' | 'MEDIUM';

const SEV_STYLE: Record<string, string> = {
  CRITICAL: 'bg-red-100 text-red-800 border-red-300',
  HIGH: 'bg-orange-100 text-orange-800 border-orange-300',
  MEDIUM: 'bg-yellow-100 text-yellow-800 border-yellow-300',
};

function FindingCard({ f }: { f: Finding }) {
  const [tab, setTab] = useState<'snippet' | 'diff'>('snippet');
  return (
    <div className="border rounded-lg p-4 bg-white shadow-sm">
      <div className="flex items-center gap-2 flex-wrap">
        <span
          className={`text-xs font-bold px-2 py-0.5 rounded border ${SEV_STYLE[f.severity]}`}
        >
          {f.severity}
        </span>
        <span className="font-mono text-sm font-bold">{f.rule_id}</span>
        <span className="font-semibold">{f.title}</span>
      </div>
      <p className="text-sm text-gray-600 mt-1">
        {f.file}:{f.line} &middot; fn {f.function}()
      </p>
      <p className="text-sm mt-2">{f.explanation}</p>
      <div className="flex gap-2 mt-3">
        <button
          className={`text-xs px-2 py-1 rounded ${tab === 'snippet' ? 'bg-gray-800 text-white' : 'bg-gray-100'}`}
          onClick={() => setTab('snippet')}
        >
          Vulnerable Snippet
        </button>
        <button
          className={`text-xs px-2 py-1 rounded ${tab === 'diff' ? 'bg-green-700 text-white' : 'bg-gray-100'}`}
          onClick={() => setTab('diff')}
        >
          Auto-Fix Unified Diff
        </button>
      </div>
      <pre className="text-xs bg-gray-900 text-gray-100 rounded p-3 mt-2 overflow-x-auto whitespace-pre-wrap">
        {tab === 'snippet' ? f.snippet : f.autofix_diff}
      </pre>
    </div>
  );
}

export default function App() {
  const [report, setReport] = useState<SentinelReport | null>(null);
  const [filter, setFilter] = useState<Filter>('ALL');
  const [onChain, setOnChain] = useState<OnChainAuditRecord | null | 'loading' | 'none'>('none');
  const fileRef = useRef<HTMLInputElement>(null);

  const loadJson = (text: string) => {
    try {
      setReport(JSON.parse(text) as SentinelReport);
      setOnChain('none');
    } catch {
      alert('Invalid report JSON');
    }
  };

  const loadDemo = async () => {
    const res = await fetch('/fixtures/vulnerable-sample.json');
    loadJson(await res.text());
  };

  const onUpload = (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    file.text().then(loadJson);
  };

  const verify = async () => {
    if (!report) return;
    setOnChain('loading');
    const rec = await verifyAuditOnTestnet(
      report.attestation.registry_contract_id,
      report.target.source_sha256,
    );
    setOnChain(rec);
  };

  const findings = (report?.findings ?? []).filter(
    (f) => filter === 'ALL' || f.severity === filter,
  );

  return (
    <div className="min-h-screen bg-gray-50 text-gray-900">
      <header className="bg-white border-b px-6 py-4 flex items-center justify-between">
        <h1 className="text-xl font-bold tracking-tight">SOROBAN SENTINEL</h1>
        <span className="text-sm text-gray-500">
          Network: Stellar Testnet (Live RPC)
        </span>
      </header>
      <main className="max-w-5xl mx-auto px-4 py-6 space-y-6">
        <div className="flex gap-2 flex-wrap">
          <button
            className="px-3 py-2 bg-gray-800 text-white rounded text-sm"
            onClick={() => fileRef.current?.click()}
          >
            Upload report.json
          </button>
          <input
            ref={fileRef}
            type="file"
            accept="application/json"
            className="hidden"
            onChange={onUpload}
          />
          <button
            className="px-3 py-2 bg-white border rounded text-sm"
            onClick={loadDemo}
          >
            Load Vulnerable Corpus Sample
          </button>
        </div>

        {!report && (
          <p className="text-gray-500 text-sm">
            Upload a report from <code>soroban-sentinel scan --format json</code>{' '}
            or load the demo sample to see the dashboard.
          </p>
        )}

        {report && (
          <>
            <div className="grid md:grid-cols-2 gap-4">
              <div className="bg-white border rounded-lg p-4 shadow-sm">
                <h2 className="font-bold">Security Score &amp; Summary</h2>
                <p className="text-3xl font-bold mt-2">
                  {report.summary.security_score} / 100{' '}
                  <span className="text-lg text-gray-500">
                    (Grade {report.summary.grade})
                  </span>
                </p>
                <p className="text-xs font-mono break-all mt-2">
                  Source SHA-256: {report.target.source_sha256}
                </p>
                <p className="text-sm mt-2">
                  Badges: {report.summary.counts.critical} CRIT |{' '}
                  {report.summary.counts.high} HIGH |{' '}
                  {report.summary.counts.medium} MED
                </p>
                <p className="text-xs text-gray-500 mt-1">
                  {report.target.project_name} &middot;{' '}
                  {report.target.files_scanned} file(s) &middot;{' '}
                  {report.scanned_at}
                </p>
              </div>
              <div className="bg-white border rounded-lg p-4 shadow-sm">
                <h2 className="font-bold">On-Chain Attestation</h2>
                <p className="text-sm mt-2 break-all">
                  Registry ID:{' '}
                  {report.attestation.registry_contract_id || '(not deployed yet)'}
                </p>
                {report.attestation.registry_contract_id && (
                  <button
                    className="mt-3 px-3 py-2 bg-green-700 text-white rounded text-sm"
                    onClick={verify}
                    disabled={onChain === 'loading'}
                  >
                    {onChain === 'loading'
                      ? 'Verifying…'
                      : 'Verify on Stellar Testnet'}
                  </button>
                )}
                {onChain === 'loading' && (
                  <p className="text-sm mt-2">Querying Soroban RPC…</p>
                )}
                {onChain && onChain !== 'loading' && onChain !== 'none' && (
                  <div className="text-sm mt-2">
                    <p className="font-bold text-green-700">
                      VERIFIED ON-CHAIN
                    </p>
                    <p>Ledger: #{onChain.ledger_seq}</p>
                    <p>
                      Auditor: {onChain.auditor.slice(0, 8)}… &middot; Score:{' '}
                      {onChain.score}
                    </p>
                  </div>
                )}
                {onChain === null && (
                  <p className="text-sm mt-2 text-red-700">
                    No attestation record found for this code hash.
                  </p>
                )}
              </div>
            </div>

            <div className="flex gap-2 flex-wrap">
              {(['ALL', 'CRITICAL', 'HIGH', 'MEDIUM'] as Filter[]).map(
                (f) => (
                  <button
                    key={f}
                    className={`text-xs px-3 py-1 rounded border ${filter === f ? 'bg-gray-800 text-white' : 'bg-white'}`}
                    onClick={() => setFilter(f)}
                  >
                    {f} (
                    {f === 'ALL'
                      ? report.findings.length
                      : report.summary.counts[f.toLowerCase() as 'critical' | 'high' | 'medium']}
                    )
                  </button>
                ),
              )}
            </div>

            <div className="space-y-4">
              {findings.map((f, i) => (
                <FindingCard key={`${f.rule_id}-${i}`} f={f} />
              ))}
              {findings.length === 0 && (
                <p className="text-sm text-gray-500">
                  No findings for this filter. Passed.
                </p>
              )}
            </div>
          </>
        )}
      </main>
    </div>
  );
}
