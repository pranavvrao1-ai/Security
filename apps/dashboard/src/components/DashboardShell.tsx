"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { usePathname, useRouter } from "next/navigation";
import {
  Shield,
  LayoutDashboard,
  FolderGit2,
  AlertTriangle,
  History,
  Wrench,
  Cloud,
  Terminal,
  FileCheck2,
  Activity,
  Bell,
  ScrollText,
  Users,
  CreditCard,
  Settings,
  BookOpen,
  LogOut,
} from "lucide-react";
import { apiFetch } from "@/lib/api";

interface MeResponse {
  user: { id: string; email: string; displayName: string; mfaEnabled: boolean };
  activeOrganizationId: string;
  role: string;
  organizations: Array<{ organizationId: string; name: string; role: string }>;
}

const NAV_ITEMS = [
  { href: "/dashboard", label: "Overview", icon: LayoutDashboard },
  { href: "/dashboard/applications", label: "Applications", icon: FolderGit2 },
  { href: "/dashboard/findings", label: "Findings", icon: AlertTriangle },
  { href: "/dashboard/scans", label: "Scan History", icon: History },
  { href: "/dashboard/remediations", label: "Remediation Centre", icon: Wrench },
  { href: "/dashboard/integrations", label: "Integrations", icon: Cloud },
  { href: "/dashboard/developer-tools", label: "Developer Tools", icon: Terminal },
  { href: "/dashboard/policies", label: "Security Policies", icon: FileCheck2 },
  { href: "/dashboard/monitoring", label: "Monitoring", icon: Activity },
  { href: "/dashboard/notifications", label: "Notifications", icon: Bell },
  { href: "/dashboard/audit-logs", label: "Audit Logs", icon: ScrollText },
  { href: "/dashboard/organization", label: "Organization", icon: Users },
  { href: "/dashboard/billing", label: "Plans & Billing", icon: CreditCard },
  { href: "/dashboard/settings", label: "User Settings", icon: Settings },
  { href: "/dashboard/docs", label: "Security Docs", icon: BookOpen },
];

export function DashboardShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const router = useRouter();
  const [me, setMe] = useState<MeResponse | null>(null);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    apiFetch<MeResponse>("/api/auth/me")
      .then((data) => {
        setMe(data);
        setLoading(false);
      })
      .catch(() => {
        router.push("/login");
      });
  }, [router]);

  async function handleLogout() {
    await apiFetch("/api/auth/logout", { method: "POST" }).catch(() => {});
    router.push("/login");
  }

  if (loading) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-[#06090f] text-slate-400">
        <div className="flex items-center gap-3">
          <Shield className="h-6 w-6 animate-pulse text-emerald-400" />
          <span className="text-sm font-medium tracking-wide">Verifying security session...</span>
        </div>
      </div>
    );
  }

  const activeOrg = me?.organizations.find((o) => o.organizationId === me.activeOrganizationId);

  return (
    <div className="flex min-h-screen bg-[#06090f] text-slate-100">
      <aside className="hidden w-64 flex-shrink-0 flex-col border-r border-slate-800/80 bg-[#0a0f1a] lg:flex">
        <div className="flex h-16 items-center gap-2.5 border-b border-slate-800/80 px-5">
          <div className="flex h-8 w-8 items-center justify-center rounded-lg bg-emerald-500/15 ring-1 ring-emerald-500/30">
            <Shield className="h-4 w-4 text-emerald-400" />
          </div>
          <div>
            <div className="text-sm font-semibold tracking-tight text-white">VibeShield</div>
            <div className="text-[11px] text-slate-400">{activeOrg?.name ?? "Workspace"}</div>
          </div>
        </div>

        <nav className="flex-1 space-y-0.5 overflow-y-auto px-3 py-4">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active =
              item.href === "/dashboard"
                ? pathname === "/dashboard"
                : pathname.startsWith(item.href);
            return (
              <Link
                key={item.href}
                href={item.href}
                className={`flex items-center gap-2.5 rounded-lg px-3 py-2 text-xs font-medium transition-colors ${
                  active
                    ? "bg-emerald-500/10 text-emerald-400 ring-1 ring-emerald-500/20"
                    : "text-slate-400 hover:bg-slate-800/50 hover:text-slate-200"
                }`}
              >
                <Icon className="h-4 w-4 flex-shrink-0" />
                <span>{item.label}</span>
              </Link>
            );
          })}
        </nav>

        <div className="border-t border-slate-800/80 p-3">
          <div className="mb-2 rounded-lg bg-[#0d131f] px-3 py-2">
            <div className="truncate text-xs font-medium text-slate-200">{me?.user.displayName}</div>
            <div className="truncate text-[11px] text-slate-400">
              {me?.user.email} · <span className="uppercase text-emerald-400">{me?.role}</span>
            </div>
          </div>
          <button
            onClick={handleLogout}
            className="flex w-full items-center gap-2 rounded-lg px-3 py-2 text-xs font-medium text-slate-400 hover:bg-slate-800/60 hover:text-rose-400"
          >
            <LogOut className="h-4 w-4" />
            <span>Sign out</span>
          </button>
        </div>
      </aside>

      <main className="flex-1 overflow-y-auto">
        <div className="mx-auto max-w-7xl px-6 py-8">{children}</div>
      </main>
    </div>
  );
}
