"use client";

import React, { useEffect, useState } from "react";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";

interface Member {
  id: string;
  email: string;
  displayName: string;
  role: string;
  mfaEnabled: boolean;
}

export default function OrganizationPage() {
  const [members, setMembers] = useState<Member[]>([]);
  const [killSwitch, setKillSwitch] = useState(false);

  useEffect(() => {
    apiFetch<Member[]>("/api/orgs/members").then(setMembers);
  }, []);

  async function toggleKillSwitch() {
    const res = await apiFetch<{ emergencyKillSwitch: boolean }>("/api/orgs/kill-switch", {
      method: "POST",
      body: JSON.stringify({ enabled: !killSwitch }),
    });
    setKillSwitch(res.emergencyKillSwitch);
  }

  return (
    <DashboardShell>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Organization & Team</h1>
          <p className="mt-1 text-sm text-slate-400">
            Role-based access control and emergency containment controls.
          </p>
        </div>
        <button
          onClick={toggleKillSwitch}
          className={`rounded-lg px-4 py-2 text-xs font-semibold ${
            killSwitch
              ? "bg-rose-500 text-white"
              : "border border-rose-500/40 bg-rose-500/10 text-rose-300"
          }`}
        >
          {killSwitch ? "Kill Switch ACTIVE (Click to Deactivate)" : "Activate Emergency Kill Switch"}
        </button>
      </div>

      <div className="mt-6 overflow-hidden rounded-xl border border-slate-800 bg-[#0d131f]">
        <table className="w-full text-left text-xs">
          <thead className="border-b border-slate-800 bg-[#0a0f1a] text-slate-400">
            <tr>
              <th className="px-4 py-3">Member</th>
              <th className="px-4 py-3">Email</th>
              <th className="px-4 py-3">Role</th>
              <th className="px-4 py-3">MFA</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {members.map((m) => (
              <tr key={m.id}>
                <td className="px-4 py-3 font-medium text-white">{m.displayName}</td>
                <td className="px-4 py-3 text-slate-300">{m.email}</td>
                <td className="px-4 py-3 uppercase text-emerald-400">{m.role}</td>
                <td className="px-4 py-3 text-slate-400">{m.mfaEnabled ? "Enabled" : "Off"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </DashboardShell>
  );
}
