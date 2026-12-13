"use client";

import React, { useEffect, useState } from "react";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";

interface Integration {
  id: string;
  provider: string;
  name: string;
  scopeMode: string;
  status: string;
  lastCheckedAt: string | null;
  lastResultJson: string | null;
}

export default function IntegrationsPage() {
  const [items, setItems] = useState<Integration[]>([]);
  const [provider, setProvider] = useState("supabase");
  const [name, setName] = useState("");
  const [credKey, setCredKey] = useState("");
  const [credVal, setCredVal] = useState("");

  const load = () => {
    apiFetch<Integration[]>("/api/integrations").then(setItems);
  };
  useEffect(load, []);

  async function addIntegration(e: React.FormEvent) {
    e.preventDefault();
    await apiFetch("/api/integrations", {
      method: "POST",
      body: JSON.stringify({
        provider,
        name,
        scopeMode: "read_only",
        credentials: credKey ? { [credKey]: credVal } : {},
      }),
    });
    setName("");
    setCredKey("");
    setCredVal("");
    load();
  }

  async function runAudit(id: string) {
    await apiFetch(`/api/integrations/${id}/audit`, { method: "POST" });
    load();
  }

  return (
    <DashboardShell>
      <h1 className="text-2xl font-bold text-white">Cloud & Platform Integrations</h1>
      <p className="mt-1 text-sm text-slate-400">
        Read-only connectors with AES-256-GCM envelope-encrypted credentials.
      </p>

      <form
        onSubmit={addIntegration}
        className="mt-6 grid gap-3 rounded-xl border border-slate-800 bg-[#0d131f] p-5 md:grid-cols-5"
      >
        <select
          value={provider}
          onChange={(e) => setProvider(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#06090f] px-3 py-2 text-xs text-white"
        >
          <option value="supabase">Supabase</option>
          <option value="vercel">Vercel</option>
          <option value="cloudflare">Cloudflare</option>
          <option value="firebase">Firebase</option>
          <option value="aws">AWS (Scaffolded)</option>
          <option value="gcp">GCP (Scaffolded)</option>
          <option value="render">Render (Scaffolded)</option>
        </select>
        <input
          required
          placeholder="Connector Name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#06090f] px-3 py-2 text-xs text-white"
        />
        <input
          placeholder="Credential Key (e.g. projectUrl)"
          value={credKey}
          onChange={(e) => setCredKey(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#06090f] px-3 py-2 text-xs text-white"
        />
        <input
          type="password"
          placeholder="Credential Value"
          value={credVal}
          onChange={(e) => setCredVal(e.target.value)}
          className="rounded-lg border border-slate-700 bg-[#06090f] px-3 py-2 text-xs text-white"
        />
        <button
          type="submit"
          className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950 hover:bg-emerald-400"
        >
          Connect Read-Only
        </button>
      </form>

      <div className="mt-6 space-y-3">
        {items.map((item) => (
          <div
            key={item.id}
            className="flex flex-wrap items-center justify-between gap-4 rounded-xl border border-slate-800 bg-[#0d131f] p-4 text-xs"
          >
            <div>
              <div className="font-semibold text-white">
                {item.name} <span className="uppercase text-emerald-400">({item.provider})</span>
              </div>
              <div className="text-slate-400">
                Scope: {item.scopeMode} · Status: {item.status}
              </div>
            </div>
            <button
              onClick={() => runAudit(item.id)}
              className="rounded-lg border border-slate-700 px-3 py-1.5 text-slate-200 hover:border-emerald-500"
            >
              Run Posture Check
            </button>
          </div>
        ))}
      </div>
    </DashboardShell>
  );
}
