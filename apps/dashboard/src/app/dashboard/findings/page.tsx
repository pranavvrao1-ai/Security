"use client";

import React, { useEffect, useState } from "react";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";

interface Finding {
  id: string;
  ruleId: string;
  title: string;
  severity: string;
  category: string;
  verificationStatus: string;
  remediationStatus: string;
  filePath: string | null;
  startLine: number | null;
  redactedEvidence: string;
  recommendedRemediation: string;
}

export default function FindingsPage() {
  const [findings, setFindings] = useState<Finding[]>([]);
  const [loading, setLoading] = useState(true);

  const load = () => {
    apiFetch<Finding[]>("/api/findings")
      .then(setFindings)
      .finally(() => setLoading(false));
  };

  useEffect(load, []);

  async function proposeRemediation(findingId: string) {
    await apiFetch("/api/remediations/propose", {
      method: "POST",
      body: JSON.stringify({ findingId }),
    });
    alert("Remediation proposal created in Remediation Centre.");
  }

  return (
    <DashboardShell>
      <h1 className="text-2xl font-bold text-white">Security Findings</h1>
      <p className="mt-1 text-sm text-slate-400">
        Normalized, deduplicated findings with redacted evidence and verification status.
      </p>

      {loading ? (
        <div className="mt-8 text-sm text-slate-400">Loading findings...</div>
      ) : findings.length === 0 ? (
        <div className="mt-8 rounded-xl border border-slate-800 bg-[#0d131f] p-8 text-center text-sm text-slate-400">
          No findings recorded yet. Run a scan from an Application page or via the CLI.
        </div>
      ) : (
        <div className="mt-6 space-y-4">
          {findings.map((f) => (
            <div key={f.id} className="rounded-xl border border-slate-800 bg-[#0d131f] p-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-2.5">
                  <span
                    className={`rounded px-2 py-0.5 text-[11px] font-bold uppercase ${
                      f.severity === "critical"
                        ? "bg-rose-500/20 text-rose-300"
                        : f.severity === "high"
                        ? "bg-amber-500/20 text-amber-300"
                        : "bg-cyan-500/20 text-cyan-300"
                    }`}
                  >
                    {f.severity}
                  </span>
                  <span className="font-mono text-xs text-slate-400">{f.ruleId}</span>
                  <h3 className="text-sm font-semibold text-white">{f.title}</h3>
                </div>
                <div className="flex items-center gap-2 text-xs">
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-300">
                    {f.verificationStatus}
                  </span>
                  <span className="rounded bg-emerald-500/10 px-2 py-0.5 text-emerald-300">
                    {f.remediationStatus}
                  </span>
                </div>
              </div>

              <div className="mt-2 text-xs text-slate-400">
                Location: <code className="text-slate-200">{f.filePath ?? "unknown"}:{f.startLine ?? 1}</code>
              </div>
              <pre className="mt-2 overflow-x-auto rounded-lg bg-[#06090f] p-3 font-mono text-xs text-slate-300">
                {f.redactedEvidence}
              </pre>
              <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
                <p className="text-xs text-slate-400">{f.recommendedRemediation}</p>
                <button
                  onClick={() => proposeRemediation(f.id)}
                  className="rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-3 py-1.5 text-xs font-medium text-emerald-300 hover:bg-emerald-500/20"
                >
                  Propose AutoFix
                </button>
              </div>
            </div>
          ))}
        </div>
      )}
    </DashboardShell>
  );
}
