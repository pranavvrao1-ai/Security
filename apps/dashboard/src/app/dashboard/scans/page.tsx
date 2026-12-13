"use client";

import React, { useEffect, useState } from "react";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";

interface Scan {
  id: string;
  projectId: string;
  triggerType: string;
  branch: string | null;
  status: string;
  summaryJson: string;
  createdAt: string;
}

export default function ScansPage() {
  const [scans, setScans] = useState<Scan[]>([]);

  useEffect(() => {
    apiFetch<Scan[]>("/api/scans").then(setScans);
  }, []);

  return (
    <DashboardShell>
      <h1 className="text-2xl font-bold text-white">Scan History</h1>
      <p className="mt-1 text-sm text-slate-400">
        Complete audit trail of manual, CLI, scheduled, and webhook-triggered scans.
      </p>

      <div className="mt-6 overflow-hidden rounded-xl border border-slate-800 bg-[#0d131f]">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-[#0a0f1a] text-slate-400">
            <tr>
              <th className="px-4 py-3">Scan ID</th>
              <th className="px-4 py-3">Trigger</th>
              <th className="px-4 py-3">Branch</th>
              <th className="px-4 py-3">Status</th>
              <th className="px-4 py-3">Created</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {scans.map((s) => (
              <tr key={s.id}>
                <td className="px-4 py-3 font-mono text-slate-200">{s.id}</td>
                <td className="px-4 py-3 text-slate-300">{s.triggerType}</td>
                <td className="px-4 py-3 text-slate-400">{s.branch ?? "main"}</td>
                <td className="px-4 py-3">
                  <span className="rounded bg-emerald-500/10 px-2 py-0.5 text-emerald-300">
                    {s.status}
                  </span>
                </td>
                <td className="px-4 py-3 text-slate-400">
                  {new Date(s.createdAt).toLocaleString()}
                </td>
              </tr>
            ))}
            {scans.length === 0 && (
              <tr>
                <td colSpan={5} className="px-4 py-8 text-center text-slate-400">
                  No scans recorded yet.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </DashboardShell>
  );
}
