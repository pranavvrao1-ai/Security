"use client";

import React, { useEffect, useState } from "react";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";

interface AuditEvent {
  id: string;
  action: string;
  resourceType: string;
  resourceId: string | null;
  ipAddress: string | null;
  createdAt: string;
}

export default function AuditLogsPage() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  useEffect(() => {
    apiFetch<AuditEvent[]>("/api/audit-events").then(setEvents).catch(() => {});
  }, []);

  return (
    <DashboardShell>
      <h1 className="text-2xl font-bold text-white">Audit Logs</h1>
      <p className="mt-1 text-sm text-slate-400">
        Append-only security audit trail (secrets redacted).
      </p>
      <div className="mt-6 overflow-hidden rounded-xl border border-slate-800 bg-[#0d131f]">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-[#0a0f1a] text-slate-400">
            <tr>
              <th className="px-4 py-3">Action</th>
              <th className="px-4 py-3">Resource</th>
              <th className="px-4 py-3">IP</th>
              <th className="px-4 py-3">Timestamp</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {events.map((ev) => (
              <tr key={ev.id}>
                <td className="px-4 py-3 font-mono text-emerald-300">{ev.action}</td>
                <td className="px-4 py-3 text-slate-300">
                  {ev.resourceType} {ev.resourceId ? `(${ev.resourceId})` : ""}
                </td>
                <td className="px-4 py-3 text-slate-400">{ev.ipAddress ?? "-"}</td>
                <td className="px-4 py-3 text-slate-400">
                  {new Date(ev.createdAt).toLocaleString()}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </DashboardShell>
  );
}
