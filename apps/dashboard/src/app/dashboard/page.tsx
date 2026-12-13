"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";
import { ShieldAlert, FolderGit2, History, CheckCircle2, Plus } from "lucide-react";
import { ResponsiveContainer, BarChart, Bar, XAxis, YAxis, Tooltip } from "recharts";

interface Project {
  id: string;
  name: string;
  repoFullName: string | null;
  framework: string | null;
  aiToolOrigin: string | null;
}

interface Finding {
  id: string;
  severity: string;
  title: string;
  remediationStatus: string;
  verificationStatus: string;
  detectedAt: string;
}

interface Scan {
  id: string;
  projectId: string;
  status: string;
  triggerType: string;
  createdAt: string;
}

export default function DashboardOverviewPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [findings, setFindings] = useState<Finding[]>([]);
  const [scans, setScans] = useState<Scan[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      apiFetch<Project[]>("/api/projects"),
      apiFetch<Finding[]>("/api/findings"),
      apiFetch<Scan[]>("/api/scans"),
    ])
      .then(([p, f, s]) => {
        setProjects(p);
        setFindings(f);
        setScans(s);
      })
      .finally(() => setLoading(false));
  }, []);

  const openFindings = findings.filter((f) => f.remediationStatus !== "verified_fixed");
  const criticalCount = openFindings.filter((f) => f.severity === "critical").length;
  const highCount = openFindings.filter((f) => f.severity === "high").length;
  const resolvedCount = findings.filter((f) => f.remediationStatus === "verified_fixed").length;

  const chartData = [
    { name: "Critical", count: criticalCount },
    { name: "High", count: highCount },
    { name: "Medium", count: openFindings.filter((f) => f.severity === "medium").length },
    { name: "Low", count: openFindings.filter((f) => f.severity === "low").length },
  ];

  return (
    <DashboardShell>
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white">Security Overview</h1>
          <p className="mt-1 text-sm text-slate-400">
            Real-time security posture across connected AI-built applications.
          </p>
        </div>
        <Link
          href="/onboarding"
          className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
        >
          <Plus className="h-4 w-4" />
          Add Application
        </Link>
      </div>

      {loading ? (
        <div className="mt-8 text-sm text-slate-400">Loading security metrics...</div>
      ) : projects.length === 0 ? (
        <div className="mt-8 rounded-2xl border border-dashed border-slate-700 bg-[#0d131f] p-10 text-center">
          <FolderGit2 className="mx-auto h-10 w-10 text-emerald-400" />
          <h2 className="mt-4 text-lg font-semibold text-white">No applications connected yet</h2>
          <p className="mx-auto mt-2 max-w-md text-sm text-slate-400">
            Connect your first application or run the VibeShield CLI to populate real scan findings.
            We never display fabricated security scores.
          </p>
          <Link
            href="/onboarding"
            className="mt-6 inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-5 py-2.5 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
          >
            Connect Application
          </Link>
        </div>
      ) : (
        <>
          <div className="mt-6 grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
            <div className="rounded-xl border border-slate-800 bg-[#0d131f] p-5">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Applications Protected</span>
                <FolderGit2 className="h-4 w-4 text-emerald-400" />
              </div>
              <div className="mt-2 text-3xl font-bold text-white">{projects.length}</div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0d131f] p-5">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Critical / High Open</span>
                <ShieldAlert className="h-4 w-4 text-rose-400" />
              </div>
              <div className="mt-2 text-3xl font-bold text-rose-400">
                {criticalCount + highCount}
              </div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0d131f] p-5">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Total Scans Executed</span>
                <History className="h-4 w-4 text-cyan-400" />
              </div>
              <div className="mt-2 text-3xl font-bold text-white">{scans.length}</div>
            </div>
            <div className="rounded-xl border border-slate-800 bg-[#0d131f] p-5">
              <div className="flex items-center justify-between text-xs text-slate-400">
                <span>Verified Fixed</span>
                <CheckCircle2 className="h-4 w-4 text-emerald-400" />
              </div>
              <div className="mt-2 text-3xl font-bold text-emerald-400">{resolvedCount}</div>
            </div>
          </div>

          <div className="mt-6 grid gap-6 lg:grid-cols-2">
            <div className="rounded-xl border border-slate-800 bg-[#0d131f] p-6">
              <h2 className="text-sm font-semibold text-white">Open Findings by Severity</h2>
              <div className="mt-4 h-56">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={chartData}>
                    <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                    <YAxis stroke="#94a3b8" fontSize={12} allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: "#0a0f1a",
                        borderColor: "#1e293b",
                        color: "#f1f5f9",
                      }}
                    />
                    <Bar dataKey="count" fill="#10b981" radius={[6, 6, 0, 0]} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            </div>

            <div className="rounded-xl border border-slate-800 bg-[#0d131f] p-6">
              <h2 className="text-sm font-semibold text-white">Recent Security Scans</h2>
              <div className="mt-4 space-y-3">
                {scans.slice(0, 5).map((s) => (
                  <div
                    key={s.id}
                    className="flex items-center justify-between rounded-lg border border-slate-800/80 bg-[#06090f] px-3.5 py-2.5 text-xs"
                  >
                    <div>
                      <div className="font-medium text-slate-200">{s.id}</div>
                      <div className="text-slate-400">Trigger: {s.triggerType}</div>
                    </div>
                    <span className="rounded-full bg-emerald-500/10 px-2.5 py-0.5 text-[11px] font-medium text-emerald-400">
                      {s.status}
                    </span>
                  </div>
                ))}
                {scans.length === 0 && (
                  <p className="text-xs text-slate-400">No scans executed yet.</p>
                )}
              </div>
            </div>
          </div>
        </>
      )}
    </DashboardShell>
  );
}
