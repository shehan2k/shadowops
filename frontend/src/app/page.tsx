"use client";

import { useEffect, useState } from "react";

const API_BASE = "http://127.0.0.1:8000";

interface TriageResult {
  threat_category?: string;
  confidence_score?: number;
  is_malicious?: boolean;
  recommended_action?: string;
  reasoning?: string;
}

interface IngestResponse {
  alert_id: string;
  sandbox_result?: Record<string, unknown>;
  rag_context?: string;
  triage?: TriageResult;
  containment_status?: string;
  audit_events?: string[];
}

export default function ShadowOpsConsole() {
  const [alertId, setAlertId] = useState("inc-ui-001");
  const [source, setSource] = useState("gateway");
  const [severity, setSeverity] = useState("medium");
  const [ipAddress, setIpAddress] = useState("198.51.100.77");
  const [url, setUrl] = useState("https://example.com");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<IngestResponse | null>(null);
  const [ledgerValid, setLedgerValid] = useState<boolean | null>(null);
  const [blockedIps, setBlockedIps] = useState<string[]>([]);

  async function refreshStatus() {
    try {
      const [ledgerRes, blocksRes] = await Promise.all([
        fetch(`${API_BASE}/api/v1/ledger/verify`),
        fetch(`${API_BASE}/api/v1/containment/blocked-ips`),
      ]);
      if (ledgerRes.ok) {
        const lData = await ledgerRes.json();
        setLedgerValid(Boolean(lData.valid));
      }
      if (blocksRes.ok) {
        const bData = await blocksRes.json();
        setBlockedIps(Array.isArray(bData.blocked_ips) ? bData.blocked_ips : []);
      }
    } catch {
      // Backend may not be running yet
    }
  }

  useEffect(() => {
    refreshStatus();
  }, []);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setLoading(true);
    setError(null);
    try {
      const res = await fetch(`${API_BASE}/api/v1/ingest`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          alert_id: alertId,
          source,
          severity,
          raw_event: {
            client: { ipAddress },
            url,
          },
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.detail || `HTTP ${res.status}`);
      }
      setResult(data);
      await refreshStatus();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Request failed");
    } finally {
      setLoading(false);
    }
  }

  return (
    <main className="min-h-screen bg-zinc-950 text-zinc-100 p-6">
      <div className="max-w-6xl mx-auto space-y-6">
        <header className="flex flex-wrap items-center justify-between gap-4 border-b border-zinc-800 pb-4">
          <div>
            <h1 className="text-2xl font-semibold tracking-tight">ShadowOps SOC Console</h1>
            <p className="text-sm text-zinc-400">
              Sandbox Detonation • Threat RAG • LangGraph Triage • WORM Ledger
            </p>
          </div>
          <div className="flex items-center gap-3 text-xs">
            <span
              className={`px-3 py-1 rounded-full border ${
                ledgerValid
                  ? "border-emerald-700 bg-emerald-950/60 text-emerald-300"
                  : "border-zinc-700 bg-zinc-900 text-zinc-400"
              }`}
            >
              WORM Ledger: {ledgerValid === null ? "Unknown" : ledgerValid ? "Verified" : "Invalid"}
            </span>
            <span className="px-3 py-1 rounded-full border border-zinc-700 bg-zinc-900 text-zinc-300">
              Blocked IPs: {blockedIps.length}
            </span>
          </div>
        </header>

        <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
          <form
            onSubmit={handleSubmit}
            className="bg-zinc-900/70 border border-zinc-800 rounded-xl p-5 space-y-4"
          >
            <h2 className="text-base font-medium">Dispatch Alert</h2>

            <div>
              <label className="block text-xs text-zinc-400 mb-1">Alert ID</label>
              <input
                value={alertId}
                onChange={(e) => setAlertId(e.target.value)}
                className="w-full rounded-lg bg-zinc-950 border border-zinc-800 px-3 py-2 text-sm"
                required
              />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs text-zinc-400 mb-1">Source</label>
                <input
                  value={source}
                  onChange={(e) => setSource(e.target.value)}
                  className="w-full rounded-lg bg-zinc-950 border border-zinc-800 px-3 py-2 text-sm"
                />
              </div>
              <div>
                <label className="block text-xs text-zinc-400 mb-1">Severity</label>
                <select
                  value={severity}
                  onChange={(e) => setSeverity(e.target.value)}
                  className="w-full rounded-lg bg-zinc-950 border border-zinc-800 px-3 py-2 text-sm"
                >
                  <option value="low">low</option>
                  <option value="medium">medium</option>
                  <option value="high">high</option>
                  <option value="critical">critical</option>
                </select>
              </div>
            </div>

            <div>
              <label className="block text-xs text-zinc-400 mb-1">Client IP (use TEST-NET for tests)</label>
              <input
                value={ipAddress}
                onChange={(e) => setIpAddress(e.target.value)}
                className="w-full rounded-lg bg-zinc-950 border border-zinc-800 px-3 py-2 text-sm"
                required
              />
            </div>

            <div>
              <label className="block text-xs text-zinc-400 mb-1">Target URL</label>
              <input
                value={url}
                onChange={(e) => setUrl(e.target.value)}
                className="w-full rounded-lg bg-zinc-950 border border-zinc-800 px-3 py-2 text-sm"
                required
              />
            </div>

            <button
              type="submit"
              disabled={loading}
              className="w-full rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 px-4 py-2 text-sm font-medium text-white"
            >
              {loading ? "Running Graph..." : "Run Triage Pipeline"}
            </button>

            {error && <p className="text-xs text-rose-400">{error}</p>}
          </form>

          <section className="lg:col-span-2 bg-zinc-900/70 border border-zinc-800 rounded-xl p-5 space-y-4">
            <h2 className="text-base font-medium">Execution Output</h2>
            {!result ? (
              <p className="text-sm text-zinc-400">
                Submit an alert on the left to inspect triage output, sandbox telemetry, RAG context, and audit steps.
              </p>
            ) : (
              <div className="space-y-4 text-sm">
                <div className="flex flex-wrap gap-2 text-xs">
                  <span className="px-2.5 py-1 rounded bg-zinc-800">
                    Malicious: {String(result.triage?.is_malicious ?? false)}
                  </span>
                  <span className="px-2.5 py-1 rounded bg-zinc-800">
                    Category: {result.triage?.threat_category ?? "n/a"}
                  </span>
                  <span className="px-2.5 py-1 rounded bg-zinc-800">
                    Action: {result.triage?.recommended_action ?? "n/a"}
                  </span>
                  <span className="px-2.5 py-1 rounded bg-zinc-800">
                    Containment: {result.containment_status ?? "none"}
                  </span>
                </div>

                <div className="bg-zinc-950 border border-zinc-800 rounded-lg p-3">
                  <div className="text-xs text-zinc-400 mb-1">Triage Reasoning</div>
                  <p>{result.triage?.reasoning}</p>
                </div>

                <div className="bg-zinc-950 border border-zinc-800 rounded-lg p-3">
                  <div className="text-xs text-zinc-400 mb-1">Audit Events</div>
                  <ul className="space-y-1 font-mono text-xs text-zinc-300">
                    {(result.audit_events ?? []).map((ev, idx) => (
                      <li key={idx}>{ev}</li>
                    ))}
                  </ul>
                </div>

                <details className="bg-zinc-950 border border-zinc-800 rounded-lg p-3">
                  <summary className="cursor-pointer text-xs text-zinc-400">
                    Sandbox & RAG Details
                  </summary>
                  <pre className="mt-2 text-xs overflow-x-auto text-zinc-300">
                    {JSON.stringify(
                      { sandbox_result: result.sandbox_result, rag_context: result.rag_context },
                      null,
                      2
                    )}
                  </pre>
                </details>
              </div>
            )}
          </section>
        </div>
      </div>
    </main>
  );
}