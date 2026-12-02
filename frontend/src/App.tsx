import { useEffect, useState } from "react";
import type { ScenarioOverviewResponse } from "./types/iam";

export function App() {
  const [scenario, setScenario] = useState<ScenarioOverviewResponse | null>(null);
  const [backendStatus, setBackendStatus] = useState<"loading" | "connected" | "offline">("loading");

  useEffect(() => {
    let cancelled = false;
    fetch("/api/v1/scenario")
      .then((res) => {
        if (!res.ok) throw new Error(`HTTP ${res.status}`);
        return res.json() as Promise<ScenarioOverviewResponse>;
      })
      .then((data) => {
        if (!cancelled) {
          setScenario(data);
          setBackendStatus("connected");
        }
      })
      .catch(() => {
        if (!cancelled) {
          setBackendStatus("offline");
        }
      });

    return () => {
      cancelled = true;
    };
  }, []);

  const baselineMetrics = scenario?.baseline_simulation.metrics;

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100">
      <header className="border-b border-slate-800 bg-slate-900/70 px-6 py-4">
        <div className="mx-auto flex max-w-6xl flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-lg font-semibold tracking-tight text-white">
              IAM Mitigator — Mission Control (Phase 1 Shell)
            </h1>
            <p className="text-xs text-slate-400">
              Read-Only Baseline Inspector · Agent Orchestration, Approval &amp; Sandbox Controls arrive in Phases 2–4
            </p>
          </div>
          <div className="flex items-center gap-3 text-xs">
            {scenario && (
              <span className="rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 font-mono text-amber-300">
                {scenario.environment.toUpperCase()} · ACCOUNT {scenario.account_id}
              </span>
            )}
            <span
              className={`rounded px-2.5 py-1 font-medium ${
                backendStatus === "connected"
                  ? "bg-emerald-500/15 text-emerald-300"
                  : backendStatus === "loading"
                    ? "bg-slate-800 text-slate-300"
                    : "bg-rose-500/15 text-rose-300"
              }`}
            >
              Backend: {backendStatus}
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto max-w-6xl space-y-6 px-6 py-8">
        <section className="rounded-lg border border-slate-800 bg-slate-900/50 p-6">
          <h2 className="text-sm font-semibold uppercase tracking-wider text-slate-400">
            Baseline Scenario Inspection
          </h2>
          {scenario && baselineMetrics ? (
            <div className="mt-4 space-y-3">
              <div className="font-mono text-sm text-sky-300">{scenario.role.arn}</div>
              <p className="text-sm text-slate-300">{scenario.role.description}</p>
              <div className="grid grid-cols-2 gap-4 pt-2 sm:grid-cols-4">
                <div className="rounded border border-slate-800 bg-slate-950 p-3">
                  <div className="text-xs text-slate-400">Baseline Verdict</div>
                  <div className="mt-1 font-mono text-sm text-amber-300">
                    {scenario.baseline_simulation.verdict}
                  </div>
                </div>
                <div className="rounded border border-slate-800 bg-slate-950 p-3">
                  <div className="text-xs text-slate-400">Permitted Catalog Pairs</div>
                  <div className="mt-1 font-mono text-sm text-white">
                    {baselineMetrics.permitted_catalog_pairs} / {baselineMetrics.total_catalog_pairs}
                  </div>
                </div>
                <div className="rounded border border-slate-800 bg-slate-950 p-3">
                  <div className="text-xs text-slate-400">Workload Probes</div>
                  <div className="mt-1 font-mono text-sm text-emerald-300">
                    {baselineMetrics.workload_probes_passed} / {baselineMetrics.workload_probes_total} Passed
                  </div>
                </div>
                <div className="rounded border border-slate-800 bg-slate-950 p-3">
                  <div className="text-xs text-slate-400">Security Probes Blocked</div>
                  <div className="mt-1 font-mono text-sm text-rose-300">
                    {baselineMetrics.security_probes_blocked} / {baselineMetrics.security_probes_total} Blocked
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <p className="mt-3 text-sm text-slate-400">
              Backend scenario data not loaded. Start the FastAPI backend on port 8000 to fetch live synthetic scenario metadata and deterministically calculated baseline metrics.
            </p>
          )}
        </section>
      </main>
    </div>
  );
}
