import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "VibeShield — Security Autopilot for AI-Built Applications",
  description:
    "Complete-lifecycle security autopilot for applications built with Claude Code, Cursor, Lovable, Bolt, Replit, and GitHub Copilot.",
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className="dark">
      <body className="min-h-screen bg-[#06090f] text-slate-100 antialiased">{children}</body>
    </html>
  );
}
