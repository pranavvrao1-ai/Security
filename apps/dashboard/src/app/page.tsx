import Link from "next/link";
import { Shield, Lock, Terminal, GitPullRequest, Activity, CheckCircle2 } from "lucide-react";

export default function LandingPage() {
  return (
    <div className="min-h-screen bg-[#06090f] text-slate-100">
      <header className="border-b border-slate-800/80 bg-[#06090f]/80 backdrop-blur">
        <div className="mx-auto flex h-16 max-w-6xl items-center justify-between px-6">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-emerald-500/15 ring-1 ring-emerald-500/30">
              <Shield className="h-4 w-4 text-emerald-400" />
            </div>
            <span className="text-base font-semibold tracking-tight text-white">VibeShield</span>
          </div>
          <div className="flex items-center gap-3">
            <Link
              href="/login"
              className="rounded-lg px-4 py-2 text-sm font-medium text-slate-300 hover:text-white"
            >
              Sign in
            </Link>
            <Link
              href="/register"
              className="rounded-lg bg-emerald-500 px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
            >
              Get started
            </Link>
          </div>
        </div>
      </header>

      <section className="mx-auto max-w-6xl px-6 py-20 text-center">
        <div className="mx-auto mb-6 inline-flex items-center gap-2 rounded-full border border-emerald-500/30 bg-emerald-500/10 px-3.5 py-1 text-xs font-medium text-emerald-300">
          Complete-Lifecycle Security Autopilot for AI-Built Apps
        </div>
        <h1 className="mx-auto max-w-3xl text-4xl font-bold tracking-tight text-white sm:text-5xl">
          You build the application. <span className="text-emerald-400">VibeShield</span> protects it.
        </h1>
        <p className="mx-auto mt-5 max-w-2xl text-base text-slate-400">
          Protect applications built with Claude Code, Cursor, Lovable, Bolt, Replit, and Copilot —
          from code generation and pre-commit checks to isolated repository scanning, verified AutoFix
          remediation, and continuous runtime monitoring.
        </p>
        <div className="mt-8 flex flex-wrap justify-center gap-4">
          <Link
            href="/register"
            className="rounded-lg bg-emerald-500 px-6 py-3 text-sm font-semibold text-slate-950 hover:bg-emerald-400"
          >
            Create Workspace
          </Link>
          <Link
            href="/dashboard"
            className="rounded-lg border border-slate-700 bg-[#0d131f] px-6 py-3 text-sm font-semibold text-slate-200 hover:border-slate-500"
          >
            Open Security Console
          </Link>
        </div>

        <div className="mt-16 grid gap-6 text-left md:grid-cols-3">
          {[
            {
              icon: Terminal,
              title: "CodeGuard CLI & MCP",
              desc: "Catch hardcoded secrets, missing Supabase RLS, and AI tool risks locally before commit.",
            },
            {
              icon: Lock,
              title: "Isolated AppScanner",
              desc: "Orchestrates Gitleaks, Semgrep, OSV-Scanner, Trivy, and VibeShield custom rules in disposable workspaces.",
            },
            {
              icon: GitPullRequest,
              title: "Verified AutoFix",
              desc: "Proposes patches, rescans in an isolated workspace, blocks regressions, and requires human approval.",
            },
          ].map((card) => {
            const Icon = card.icon;
            return (
              <div
                key={card.title}
                className="rounded-xl border border-slate-800 bg-[#0d131f] p-6"
              >
                <Icon className="h-5 w-5 text-emerald-400" />
                <h3 className="mt-4 text-base font-semibold text-white">{card.title}</h3>
                <p className="mt-2 text-sm text-slate-400">{card.desc}</p>
              </div>
            );
          })}
        </div>

        <div className="mt-12 rounded-xl border border-slate-800/80 bg-[#0d131f]/70 p-5 text-left text-xs text-slate-400">
          <div className="flex items-center gap-2 font-semibold text-slate-200">
            <CheckCircle2 className="h-4 w-4 text-emerald-400" />
            Honest Security Promise
          </div>
          <p className="mt-1.5">
            No platform can guarantee 100% immunity against every attacker. VibeShield focuses on
            evidence-based verification, strict tenant isolation, least-privilege credentials, and
            deterministic security gates.
          </p>
        </div>
      </section>
    </div>
  );
}
