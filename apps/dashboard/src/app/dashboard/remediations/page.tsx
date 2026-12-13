"use client";

import React, { useEffect, useState } from "react";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";

interface Remediation {
  id: string;
  findingId: string;
  branchName: string | null;
  status: string;
  explanation: string;
  proposedPatch: string;
}

export default function RemediationsPage() {
  const [items, setItems] = useState<Remediation[]>([]);
  const load = () => {
    apiFetch<Remediation[]>("/api/remediations").then(setItems);
  };
  useEffect(load, []);

  async function approve(id: string) {
    try {
      await apiFetch(`/api/remediations/${id}/approve`, { method: "POST" });
      load();
    } catch (err: unknown) {
      alert(err instanceof Error ? err.message : "Approval failed");
    }
  }

  return (
    <DashboardShell>
      <h1 className="text-2xl font-bold text-white">Remediation Centre</h1>
      <p className="mt-1 text-sm text-slate-400">
        Proposed AutoFix patches, isolated rescan verification, and human approval gates.
      </p>

      <div className="mt-6 space-y-4">
        {items.map((r) => (
          <div key={r.id} className="rounded-xl border border-slate-800 bg-[#0d131f] p-5">
            <div className="flex items-center justify-between">
              <div className="font-mono text-xs text-slate-300">
                {r.id} · Branch: {r.branchName ?? "n/a"}
              </div>
              <span className="rounded bg-cyan-500/10 px-2.5 py-0.5 text-xs text-cyan-300">
                {r.status}
              </span>
            </div>
            <p className="mt-2 text-xs text-slate-300">{r.explanation}</p>
            <pre className="mt-3 overflow-x-auto rounded-lg bg-[#06090f] p-3 font-mono text-xs text-emerald-300">
              {r.proposedPatch}
            </pre>
            {r.status === "rescan_passed" && (
              <button
                onClick={() => approve(r.id)}
                className="mt-3 rounded-lg bg-emerald-500 px-4 py-1.5 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
              >
                Approve & Mark Verified Fixed
              </button>
            )}
          </div>
        ))}
        {items.length === 0 && (
          <div className="rounded-xl border border-slate-800 bg-[#0d131f] p-8 text-center text-sm text-slate-400">
            No remediation proposals yet. Propose a fix from the Findings page.
          </div>
        )}
      </div>
    </DashboardShell>
  );
}
