"use client";

import React from "react";
import { DashboardShell } from "@/components/DashboardShell";

export default function SecurityDocsPage() {
  return (
    <DashboardShell>
      <h1 className="text-2xl font-bold text-white">VibeShield Security Documentation</h1>
      <div className="mt-6 space-y-4 rounded-xl border border-slate-800 bg-[#0d131f] p-6 text-sm text-slate-300">
        <p>
          <strong>Control Plane vs. Execution Plane:</strong> VibeShield never executes customer
          repository code inside the public API or dashboard process. Static scanners run in
          disposable directories with scrubbed environments.
        </p>
        <p>
          <strong>Tenant Isolation:</strong> Every API request validates user membership in the
          target organization and enforces PostgreSQL Row-Level Security (RLS).
        </p>
        <p>
          <strong>Honest Verification:</strong> Findings distinguish between{" "}
          <code>verified</code>, <code>inferred</code>, <code>unverified</code>, and{" "}
          <code>not_applicable</code>.
        </p>
      </div>
    </DashboardShell>
  );
}
