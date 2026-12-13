"use client";

import React, { useEffect, useState } from "react";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";

interface ApiToken {
  id: string;
  name: string;
  createdAt: string;
  revokedAt: string | null;
}

export default function DeveloperToolsPage() {
  const [tokens, setTokens] = useState<ApiToken[]>([]);
  const [name, setName] = useState("");
  const [newToken, setNewToken] = useState("");

  const load = () => apiFetch<ApiToken[]>("/api/tokens").then(setTokens);
  useEffect(() => {
    load();
  }, []);

  async function createToken(e: React.FormEvent) {
    e.preventDefault();
    const res = await apiFetch<{ token: string }>("/api/tokens", {
      method: "POST",
      body: JSON.stringify({ name }),
    });
    setNewToken(res.token);
    setName("");
    load();
  }

  return (
    <DashboardShell>
      <h1 className="text-2xl font-bold text-white">Developer Tools (CLI & MCP)</h1>
      <p className="mt-1 text-sm text-slate-400">
        Connect Cursor, Claude Code, and local pre-commit hooks to VibeShield.
      </p>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-[#0d131f] p-5">
          <h2 className="text-sm font-semibold text-white">VibeShield CLI</h2>
          <pre className="mt-3 overflow-x-auto rounded-lg bg-[#06090f] p-3 font-mono text-xs text-emerald-300">
{`npx vibeshield init --pre-commit
npx vibeshield scan . --fail-on critical
npx vibeshield secrets .`}
          </pre>
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0d131f] p-5">
          <h2 className="text-sm font-semibold text-white">Claude Code / Cursor MCP Config</h2>
          <pre className="mt-3 overflow-x-auto rounded-lg bg-[#06090f] p-3 font-mono text-xs text-cyan-300">
{`{
  "mcpServers": {
    "vibeshield": {
      "command": "node",
      "args": ["packages/mcp-server/dist/index.js"]
    }
  }
}`}
          </pre>
        </div>
      </div>

      <div className="mt-6 rounded-xl border border-slate-800 bg-[#0d131f] p-5">
        <h2 className="text-sm font-semibold text-white">Scoped API Tokens</h2>
        <form onSubmit={createToken} className="mt-3 flex gap-3">
          <input
            required
            placeholder="Token name (e.g. Local Laptop CLI)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            className="flex-1 rounded-lg border border-slate-700 bg-[#06090f] px-3 py-2 text-xs text-white"
          />
          <button
            type="submit"
            className="rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950"
          >
            Generate Token
          </button>
        </form>
        {newToken && (
          <div className="mt-3 rounded-lg border border-emerald-500/40 bg-emerald-500/10 p-3 text-xs text-emerald-300">
            Copy this token now (shown once): <code className="font-bold">{newToken}</code>
          </div>
        )}
        <div className="mt-4 space-y-2 text-xs">
          {tokens.map((t) => (
            <div key={t.id} className="flex justify-between rounded bg-[#06090f] px-3 py-2">
              <span className="text-slate-200">{t.name}</span>
              <span className="text-slate-400">{t.revokedAt ? "Revoked" : "Active"}</span>
            </div>
          ))}
        </div>
      </div>
    </DashboardShell>
  );
}
