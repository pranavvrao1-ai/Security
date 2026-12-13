"use client";

import React, { useEffect, useState } from "react";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";

interface Policy {
  blockCriticalOnPr: boolean;
  blockHighOnPr: boolean;
  requireMfaForAdmins: boolean;
  requireHumanApprovalForAutofix: boolean;
}

export default function PoliciesPage() {
  const [policy, setPolicy] = useState<Policy | null>(null);

  useEffect(() => {
    apiFetch<Policy>("/api/policies").then(setPolicy);
  }, []);

  async function toggle(key: keyof Policy) {
    if (!policy) return;
    const updated = await apiFetch<Policy>("/api/policies", {
      method: "PATCH",
      body: JSON.stringify({ [key]: !policy[key] }),
    });
    setPolicy(updated);
  }

  return (
    <DashboardShell>
      <h1 className="text-2xl font-bold text-white">Security Policies</h1>
      <p className="mt-1 text-sm text-slate-400">
        Organization-wide release gates, MFA enforcement, and AutoFix human-approval rules.
      </p>

      {policy && (
        <div className="mt-6 space-y-3 rounded-xl border border-slate-800 bg-[#0d131f] p-6">
          {(
            [
              ["blockCriticalOnPr", "Block Pull Requests on Critical Findings"],
              ["blockHighOnPr", "Block Pull Requests on High Findings"],
              ["requireMfaForAdmins", "Require MFA / Passkey for Organization Admins"],
              ["requireHumanApprovalForAutofix", "Require Explicit Human Approval for AutoFix PRs"],
            ] as Array<[keyof Policy, string]>
          ).map(([key, label]) => (
            <div key={key} className="flex items-center justify-between border-b border-slate-800/70 pb-3 last:border-none last:pb-0">
              <span className="text-sm text-slate-200">{label}</span>
              <button
                onClick={() => toggle(key)}
                className={`rounded-full px-3.5 py-1 text-xs font-semibold ${
                  policy[key]
                    ? "bg-emerald-500/20 text-emerald-300 ring-1 ring-emerald-500/40"
                    : "bg-slate-800 text-slate-400"
                }`}
              >
                {policy[key] ? "Enabled" : "Disabled"}
              </button>
            </div>
          ))}
        </div>
      )}
    </DashboardShell>
  );
}
