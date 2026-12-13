"use client";

import React, { useEffect, useState } from "react";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";

interface Target {
  id: string;
  url: string;
  domainVerified: boolean;
  lastCheckedAt: string | null;
  lastPostureJson: string | null;
}

export default function MonitoringPage() {
  const [targets, setTargets] = useState<Target[]>([]);
  const load = () => apiFetch<Target[]>("/api/monitoring").then(setTargets);
  useEffect(() => {
    load();
  }, []);

  async function checkNow(id: string) {
    await apiFetch(`/api/monitoring/${id}/check`, { method: "POST" });
    load();
  }

  return (
    <DashboardShell>
      <h1 className="text-2xl font-bold text-white">Runtime Monitoring</h1>
      <p className="mt-1 text-sm text-slate-400">
        SSRF-protected HTTPS, TLS, and security header posture checks for verified domains.
      </p>
      <div className="mt-6 space-y-3">
        {targets.map((t) => (
          <div key={t.id} className="rounded-xl border border-slate-800 bg-[#0d131f] p-4 text-xs">
            <div className="flex items-center justify-between">
              <span className="font-semibold text-white">{t.url}</span>
              <button
                onClick={() => checkNow(t.id)}
                className="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-200 hover:border-emerald-500"
              >
                Check Posture
              </button>
            </div>
            {t.lastPostureJson && (
              <pre className="mt-3 overflow-x-auto rounded bg-[#06090f] p-3 text-slate-300">
                {t.lastPostureJson}
              </pre>
            )}
          </div>
        ))}
        {targets.length === 0 && (
          <div className="rounded-xl border border-slate-800 bg-[#0d131f] p-8 text-center text-sm text-slate-400">
            No monitoring targets registered yet.
          </div>
        )}
      </div>
    </DashboardShell>
  );
}
