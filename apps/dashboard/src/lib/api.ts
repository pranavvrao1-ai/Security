export const API_BASE = process.env.NEXT_PUBLIC_API_URL || "http://localhost:4000";

function getCsrfTokenFromCookie(): string | undefined {
  if (typeof document === "undefined") return undefined;
  const match = document.cookie
    .split(";")
    .map((c) => c.trim())
    .find((c) => c.startsWith("vibeshield_csrf="));
  return match ? decodeURIComponent(match.slice("vibeshield_csrf=".length)) : undefined;
}

export async function apiFetch<T = unknown>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const method = (options.method ?? "GET").toUpperCase();
  const csrfToken =
    method !== "GET" && method !== "HEAD" && method !== "OPTIONS"
      ? getCsrfTokenFromCookie()
      : undefined;

  const res = await fetch(`${API_BASE}${path}`, {
    ...options,
    credentials: "include",
    headers: {
      "Content-Type": "application/json",
      ...(csrfToken ? { "x-csrf-token": csrfToken } : {}),
      ...(options.headers || {}),
    },
  });

  if (!res.ok) {
    let errMsg = `HTTP ${res.status}`;
    try {
      const data = (await res.json()) as { error?: string };
      if (data.error) errMsg = data.error;
    } catch {
      // ignore
    }
    throw new Error(errMsg);
  }

  return (await res.json()) as T;
}
