"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";
import { Plus, FolderGit2, ArrowRight } from "lucide-react";

interface Project {
  id: string;
  name: string;
  repoFullName: string | null;
  framework: string | null;
  aiToolOrigin: string | null;
  createdAt: string;
}

export default function ApplicationsPage() {
  const [projects, setProjects] = useState<Project[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiFetch<Project[]>("/api/projects")
      .then(setProjects)
      .finally(() => setLoading(false));
  }, []);

  return (
    <DashboardShell>
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Applications</h1>
          <p className="mt-1 text-sm text-slate-400">
            Manage protected repositories and AI-built projects.
          </p>
        </div>
        <Link
          href="/onboarding"
          className="inline-flex items-center gap-2 rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
        >
          <Plus className="h-4 w-4" />
          New Application
        </Link>
      </div>

      {loading ? (
        <div className="mt-8 text-sm text-slate-400">Loading applications...</div>
      ) : (
        <div className="mt-6 grid gap-4 md:grid-cols-2 lg:grid-cols-3">
          {projects.map((p) => (
            <Link
              key={p.id}
              href={`/dashboard/applications/${p.id}`}
              className="group rounded-xl border border-slate-800 bg-[#0d131f] p-5 transition-colors hover:border-emerald-500/40"
            >
              <div className="flex items-start justify-between">
                <FolderGit2 className="h-5 w-5 text-emerald-400" />
                <ArrowRight className="h-4 w-4 text-slate-500 group-hover:text-emerald-400" />
              </div>
              <h2 className="mt-3 text-base font-semibold text-white">{p.name}</h2>
              <p className="mt-1 truncate text-xs text-slate-400">
                {p.repoFullName || "Local / Manual Repository"}
              </p>
              <div className="mt-4 flex flex-wrap gap-2 text-[11px]">
                {p.framework && (
                  <span className="rounded bg-slate-800 px-2 py-0.5 text-slate-300">
                    {p.framework}
                  </span>
                )}
                {p.aiToolOrigin && (
                  <span className="rounded bg-cyan-500/10 px-2 py-0.5 text-cyan-300">
                    {p.aiToolOrigin}
                  </span>
                )}
              </div>
            </Link>
          ))}
        </div>
      )}
    </DashboardShell>
  );
}
