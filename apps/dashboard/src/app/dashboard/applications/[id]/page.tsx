"use client";

import React, { useEffect, useState } from "react";
import { useParams } from "next/navigation";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";
import { Play, Download } from "lucide-react";

interface Project {
  id: string;
  name: string;
  repoFullName: string | null;
  framework: string | null;
  aiToolOrigin: string | null;
  defaultBranch: string;
}

export default function ApplicationDetailPage() {
  const { id } = useParams<{ id: string }>();
  const [project, setProject] = useState<Project | null>(null);
  const [localPath, setLocalPath] = useState("");
  const [scanning, setScanning] = useState(false);
  const [scanResult, setScanResult] = useState<string>("");
  const [error, setError] = useState("");

  useEffect(() => {
    apiFetch<Project>(`/api/projects/${id}`).then(setProject).catch((e) => setError(e.message));
  }, [id]);

  async function runScan(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    setScanning(true);
    try {
      const res = await apiFetch<{ scanId: string; summary: { findingsCount: number; filesScanned: number } }>(
        `/api/projects/${id}/scan`,
        {
          method: "POST",
          body: JSON.stringify({ localPath }),
        }
      );
      setScanResult(
        `Scan ${res.scanId} completed: ${res.summary.filesScanned} file(s) scanned, ${res.summary.findingsCount} finding(s) detected.`
      );
    } catch (err: unknown) {
      setError(err instanceof Error ? err.message : "Scan failed");
    } finally {
      setScanning(false);
    }
  }

  async function downloadPassport() {
    const data = await apiFetch(`/api/projects/${id}/passport`);
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: "application/json" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `vibeshield-passport-${id}.json`;
    a.click();
    URL.revokeObjectURL(url);
  }

  return (
    <DashboardShell>
      {project ? (
        <>
          <div className="flex flex-wrap items-center justify-between gap-4">
            <div>
              <h1 className="text-2xl font-bold text-white">{project.name}</h1>
              <p className="mt-1 text-sm text-slate-400">
                {project.repoFullName || "Unlinked"} · Branch: {project.defaultBranch}
              </p>
            </div>
            <button
              onClick={downloadPassport}
              className="inline-flex items-center gap-2 rounded-lg border border-slate-700 bg-[#0d131f] px-4 py-2 text-xs font-semibold text-slate-200 hover:border-emerald-500/50"
            >
              <Download className="h-4 w-4 text-emerald-400" />
              Download Security Passport
            </button>
          </div>

          <form
            onSubmit={runScan}
            className="mt-6 rounded-xl border border-slate-800 bg-[#0d131f] p-6"
          >
            <h2 className="text-sm font-semibold text-white">Run Repository Security Scan</h2>
            <p className="mt-1 text-xs text-slate-400">
              Provide an authorized local repository path to execute VibeShield scanners.
            </p>
            <div className="mt-4 flex flex-wrap gap-3">
              <input
                required
                value={localPath}
                onChange={(e) => setLocalPath(e.target.value)}
                placeholder="e.g. C:\Users\prana\Security\tests\fixtures\vulnerable-app"
                className="flex-1 rounded-lg border border-slate-700 bg-[#06090f] px-3 py-2 text-sm text-white"
              />
              <button
                type="submit"
                disabled={scanning}
                className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-5 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400 disabled:opacity-50"
              >
                <Play className="h-4 w-4" />
                {scanning ? "Scanning..." : "Run Scan"}
              </button>
            </div>
            {scanResult && (
              <div className="mt-4 rounded-lg border border-emerald-500/30 bg-emerald-500/10 p-3 text-xs text-emerald-300">
                {scanResult}
              </div>
            )}
            {error && (
              <div className="mt-4 rounded-lg border border-rose-500/30 bg-rose-500/10 p-3 text-xs text-rose-300">
                {error}
              </div>
            )}
          </form>
        </>
      ) : (
        <div className="text-sm text-slate-400">Loading project...</div>
      )}
    </DashboardShell>
  );
}
