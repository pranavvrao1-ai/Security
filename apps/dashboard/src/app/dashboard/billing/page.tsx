"use client";

import React from "react";
import { DashboardShell } from "@/components/DashboardShell";

const PLANS = [
  {
    name: "Developer Free",
    price: "$0",
    features: ["Local CLI & MCP Server", "Up to 3 Projects", "VibeShield Deterministic Rules"],
  },
  {
    name: "Pro Team",
    price: "$49/mo",
    features: ["Unlimited Projects", "GitHub App PR Checks", "Verified AutoFix & Cloud Connectors"],
  },
  {
    name: "Enterprise",
    price: "Custom",
    features: ["Dedicated MicroVM Runners", "KMS Envelope Encryption", "SAML/WebAuthn Enforcement & SLA"],
  },
];

export default function BillingPage() {
  return (
    <DashboardShell>
      <h1 className="text-2xl font-bold text-white">Plans & Billing</h1>
      <p className="mt-1 text-sm text-slate-400">
        Billing-ready plan structure (payment gateway integration deferred for post-beta).
      </p>
      <div className="mt-6 grid gap-6 md:grid-cols-3">
        {PLANS.map((p) => (
          <div key={p.name} className="rounded-xl border border-slate-800 bg-[#0d131f] p-6">
            <h2 className="text-base font-semibold text-white">{p.name}</h2>
            <div className="mt-2 text-2xl font-bold text-emerald-400">{p.price}</div>
            <ul className="mt-4 space-y-2 text-xs text-slate-300">
              {p.features.map((f) => (
                <li key={f}>• {f}</li>
              ))}
            </ul>
          </div>
        ))}
      </div>
    </DashboardShell>
  );
}
