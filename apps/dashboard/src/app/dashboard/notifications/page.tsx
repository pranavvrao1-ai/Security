"use client";

import React, { useEffect, useState } from "react";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";

interface Notification {
  id: string;
  severity: string;
  title: string;
  message: string;
  readAt: string | null;
  createdAt: string;
}

export default function NotificationsPage() {
  const [items, setItems] = useState<Notification[]>([]);
  const load = () => apiFetch<Notification[]>("/api/notifications").then(setItems);
  useEffect(() => {
    load();
  }, []);

  async function markRead(id: string) {
    await apiFetch(`/api/notifications/${id}/read`, { method: "POST" });
    load();
  }

  return (
    <DashboardShell>
      <h1 className="text-2xl font-bold text-white">Security Notifications</h1>
      <div className="mt-6 space-y-3">
        {items.map((n) => (
          <div key={n.id} className="flex items-center justify-between rounded-xl border border-slate-800 bg-[#0d131f] p-4 text-xs">
            <div>
              <div className="font-semibold text-white">{n.title}</div>
              <div className="mt-1 text-slate-400">{n.message}</div>
            </div>
            {!n.readAt && (
              <button
                onClick={() => markRead(n.id)}
                className="rounded border border-slate-700 px-3 py-1 text-slate-300 hover:border-emerald-500"
              >
                Mark read
              </button>
            )}
          </div>
        ))}
        {items.length === 0 && (
          <div className="rounded-xl border border-slate-800 bg-[#0d131f] p-8 text-center text-sm text-slate-400">
            No security notifications.
          </div>
        )}
      </div>
    </DashboardShell>
  );
}
