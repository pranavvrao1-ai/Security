"use client";

import React, { useState } from "react";
import { useRouter } from "next/navigation";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";

export default function OnboardingPage() {
  const router = useRouter();
  const [name, setName] = useState("");
  const [repoFullName, setRepoFullName] = useState("");
  const [framework, setFramework] = useState("Next.js");
  const [aiToolOrigin, setAiToolOrigin] = useState("Cursor");
  const [error, setError] = useState("");
  const [loading, setLoading] = useState(false);

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setLoading(true);
    try {
      const proj = await apiFetch<{ id: string }>("/api/projects", {
        method: "POST",
        body: JSON.stringify({ name, repoFullName, framework, aiToolOrigin }),
      });
      router.push(`/dashboard/applications/${proj.id}`);
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Failed to create project");
    } finally {
      setLoading(false);
    }
  }

  return (
    <DashboardShell>
      <div className="mx-auto max-w-xl">
        <h1 className="text-2xl font-bold text-white">Connect Your First Application</h1>
        <p className="mt-1 text-sm text-slate-400">
          Register an AI-built application to begin scanning, policy enforcement, and monitoring.
        </p>

        {error && (
          <div className="mt-4 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
            {error}
          </div>
        )}

        <form
          onSubmit={handleCreate}
          className="mt-6 space-y-4 rounded-xl border border-slate-800 bg-[#0d131f] p-6"
        >
          <div>
            <label className="block text-xs font-medium text-slate-300">Application Name</label>
            <input
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="My SaaS App"
              className="mt-1 w-full rounded-lg border border-slate-700 bg-[#06090f] px-3 py-2 text-sm text-white"
            />
          </div>
          <div>
            <label className="block text-xs font-medium text-slate-300">
              GitHub Repository (owner/repo)
            </label>
            <input
              value={repoFullName}
              onChange={(e) => setRepoFullName(e.target.value)}
              placeholder="acme/my-saas-app"
              className="mt-1 w-full rounded-lg border border-slate-700 bg-[#06090f] px-3 py-2 text-sm text-white"
            />
          </div>
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label className="block text-xs font-medium text-slate-300">Framework</label>
              <select
                value={framework}
                onChange={(e) => setFramework(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#06090f] px-3 py-2 text-sm text-white"
              >
                <option>Next.js</option>
                <option>React</option>
                <option>Express</option>
                <option>FastAPI</option>
                <option>Python</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-300">Built With</label>
              <select
                value={aiToolOrigin}
                onChange={(e) => setAiToolOrigin(e.target.value)}
                className="mt-1 w-full rounded-lg border border-slate-700 bg-[#06090f] px-3 py-2 text-sm text-white"
              >
                <option>Cursor</option>
                <option>Claude Code</option>
                <option>Lovable</option>
                <option>Bolt</option>
                <option>Replit</option>
                <option>GitHub Copilot</option>
                <option>VS Code</option>
              </select>
            </div>
          </div>

          <button
            type="submit"
            disabled={loading}
            className="w-full rounded-lg bg-emerald-500 py-2.5 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
          >
            {loading ? "Creating..." : "Create Application"}
          </button>
        </form>
      </div>
    </DashboardShell>
  );
}
