"use client";

import React, { useEffect, useState } from "react";
import { DashboardShell } from "@/components/DashboardShell";
import { apiFetch } from "@/lib/api";

interface SessionInfo {
  id: string;
  ipAddress: string | null;
  userAgent: string | null;
  mfaVerified: boolean;
  current: boolean;
  createdAt: string;
}

export default function UserSettingsPage() {
  const [qrSecret, setQrSecret] = useState("");
  const [otpauth, setOtpauth] = useState("");
  const [code, setCode] = useState("");
  const [status, setStatus] = useState("");
  const [sessions, setSessions] = useState<SessionInfo[]>([]);
  const [passkeyStatus, setPasskeyStatus] = useState("");

  const loadSessions = () => {
    apiFetch<SessionInfo[]>("/api/auth/sessions").then(setSessions).catch(() => {});
  };

  useEffect(() => {
    loadSessions();
  }, []);

  async function startMfa() {
    const res = await apiFetch<{ manualSecret: string; otpauthUrl: string }>("/api/auth/mfa/setup", {
      method: "POST",
    });
    setQrSecret(res.manualSecret);
    setOtpauth(res.otpauthUrl);
  }

  async function verifyMfa(e: React.FormEvent) {
    e.preventDefault();
    try {
      await apiFetch("/api/auth/mfa/verify", {
        method: "POST",
        body: JSON.stringify({ code }),
      });
      setStatus("TOTP MFA enabled and verified for this session.");
    } catch (err: unknown) {
      setStatus(err instanceof Error ? err.message : "Verification failed");
    }
  }

  async function enrollPasskey() {
    setPasskeyStatus("");
    try {
      if (typeof window === "undefined" || !window.PublicKeyCredential) {
        setPasskeyStatus("WebAuthn is not supported in this browser.");
        return;
      }
      const { challengeId, options } = await apiFetch<{
        challengeId: string;
        options: PublicKeyCredentialCreationOptions & { challenge: string; user: { id: string } };
      }>("/api/auth/webauthn/register/options", { method: "POST" });

      const toBuf = (b64u: string) => {
        const b64 = b64u.replace(/-/g, "+").replace(/_/g, "/");
        return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
      };

      const cred = (await navigator.credentials.create({
        publicKey: {
          ...options,
          challenge: toBuf(options.challenge),
          user: { ...options.user, id: toBuf(options.user.id) },
        },
      })) as PublicKeyCredential | null;

      if (!cred) {
        setPasskeyStatus("Passkey creation cancelled.");
        return;
      }
      const att = cred.response as AuthenticatorAttestationResponse;
      const toB64u = (buf: ArrayBuffer) =>
        btoa(String.fromCharCode(...new Uint8Array(buf)))
          .replace(/\+/g, "-")
          .replace(/\//g, "_")
          .replace(/=+$/, "");

      await apiFetch("/api/auth/webauthn/register/verify", {
        method: "POST",
        body: JSON.stringify({
          challengeId,
          deviceName: "Browser Passkey",
          response: {
            id: cred.id,
            rawId: toB64u(cred.rawId),
            type: cred.type,
            response: {
              attestationObject: toB64u(att.attestationObject),
              clientDataJSON: toB64u(att.clientDataJSON),
            },
          },
        }),
      });
      setPasskeyStatus("Passkey registered and verified cryptographically.");
    } catch (err: unknown) {
      setPasskeyStatus(err instanceof Error ? err.message : "Passkey enrollment failed");
    }
  }

  async function revokeSession(id: string) {
    await apiFetch(`/api/auth/sessions/${id}`, { method: "DELETE" });
    loadSessions();
  }

  async function revokeAllOthers() {
    await apiFetch("/api/auth/sessions/revoke-all", { method: "POST" });
    loadSessions();
  }

  return (
    <DashboardShell>
      <h1 className="text-2xl font-bold text-white">User Security Settings</h1>
      <p className="mt-1 text-sm text-slate-400">
        Configure TOTP Multi-Factor Authentication, WebAuthn Passkeys, and active sessions.
      </p>

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <div className="rounded-xl border border-slate-800 bg-[#0d131f] p-6">
          <h2 className="text-sm font-semibold text-white">Authenticator App (TOTP MFA)</h2>
          {!qrSecret ? (
            <button
              onClick={startMfa}
              className="mt-4 rounded-lg bg-emerald-500 px-4 py-2 text-xs font-semibold text-slate-950"
            >
              Enroll TOTP MFA
            </button>
          ) : (
            <div className="mt-4 space-y-3 text-xs">
              <div className="text-slate-300">
                Manual Secret: <code className="text-emerald-300">{qrSecret}</code>
              </div>
              <div className="break-all text-slate-400">URI: {otpauth}</div>
              <form onSubmit={verifyMfa} className="flex gap-2">
                <input
                  required
                  placeholder="Enter 6-digit code"
                  value={code}
                  onChange={(e) => setCode(e.target.value)}
                  className="rounded-lg border border-slate-700 bg-[#06090f] px-3 py-2 text-white"
                />
                <button
                  type="submit"
                  className="rounded-lg bg-emerald-500 px-4 py-2 font-semibold text-slate-950"
                >
                  Verify & Enable
                </button>
              </form>
            </div>
          )}
          {status && <p className="mt-3 text-xs text-emerald-400">{status}</p>}
        </div>

        <div className="rounded-xl border border-slate-800 bg-[#0d131f] p-6">
          <h2 className="text-sm font-semibold text-white">Hardware / Platform Passkey (WebAuthn)</h2>
          <p className="mt-1 text-xs text-slate-400">
            Phishing-resistant FIDO2 passkey bound to this origin and RP ID.
          </p>
          <button
            onClick={enrollPasskey}
            className="mt-4 rounded-lg border border-emerald-500/40 bg-emerald-500/10 px-4 py-2 text-xs font-semibold text-emerald-300 hover:bg-emerald-500/20"
          >
            Register Passkey
          </button>
          {passkeyStatus && <p className="mt-3 text-xs text-cyan-300">{passkeyStatus}</p>}
        </div>
      </div>

      <div className="mt-6 rounded-xl border border-slate-800 bg-[#0d131f] p-6">
        <div className="flex items-center justify-between">
          <h2 className="text-sm font-semibold text-white">Active Sessions</h2>
          <button
            onClick={revokeAllOthers}
            className="rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-1.5 text-xs font-medium text-rose-300"
          >
            Revoke All Other Sessions
          </button>
        </div>
        <div className="mt-4 space-y-2 text-xs">
          {sessions.map((s) => (
            <div
              key={s.id}
              className="flex items-center justify-between rounded-lg bg-[#06090f] px-4 py-2.5"
            >
              <div>
                <div className="font-mono text-slate-200">
                  {s.id} {s.current && <span className="text-emerald-400">(current)</span>}
                </div>
                <div className="text-slate-400">
                  IP: {s.ipAddress ?? "unknown"} · MFA: {s.mfaVerified ? "verified" : "no"}
                </div>
              </div>
              {!s.current && (
                <button
                  onClick={() => revokeSession(s.id)}
                  className="rounded border border-slate-700 px-3 py-1 text-slate-300 hover:border-rose-500 hover:text-rose-300"
                >
                  Revoke
                </button>
              )}
            </div>
          ))}
        </div>
      </div>
    </DashboardShell>
  );
}
