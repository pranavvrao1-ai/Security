import dns from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import net from "node:net";

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "metadata.google.internal",
  "metadata.goog",
  "169.254.169.254",
  "100.100.100.200",
]);

function isPrivateIpv4Parts(parts: number[]): boolean {
  if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
  const [a, b, c] = parts;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // 10.0.0.0/8
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT 100.64.0.0/10
  if (a === 127) return true; // Loopback 127.0.0.0/8
  if (a === 169 && b === 254) return true; // Link-local & cloud metadata 169.254.0.0/16
  if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
  if (a === 192 && b === 168) return true; // 192.168.0.0/16
  if (a === 192 && b === 0 && c === 0) return true; // 192.0.0.0/24
  if (a === 198 && (b === 18 || b === 19)) return true; // Benchmarking 198.18.0.0/15
  if (a >= 224) return true; // Multicast & reserved
  return false;
}

function parseIpv6Groups(rawIp: string): number[] | null {
  const withoutZone = rawIp.split("%")[0].replace(/^\[|\]$/g, "").toLowerCase();
  if (!net.isIPv6(withoutZone)) return null;

  const halves = withoutZone.split("::");
  if (halves.length > 2) return null;

  const parseSide = (side: string): number[] | null => {
    if (!side) return [];
    const tokens = side.split(":");
    const out: number[] = [];
    for (let i = 0; i < tokens.length; i++) {
      const tok = tokens[i];
      if (tok.includes(".")) {
        // Trailing IPv4 dotted-quad
        if (i !== tokens.length - 1 || !net.isIPv4(tok)) return null;
        const p = tok.split(".").map(Number);
        out.push((p[0] << 8) | p[1], (p[2] << 8) | p[3]);
      } else {
        const val = Number.parseInt(tok, 16);
        if (Number.isNaN(val) || val < 0 || val > 0xffff) return null;
        out.push(val);
      }
    }
    return out;
  };

  const left = parseSide(halves[0]);
  if (!left) return null;

  if (halves.length === 1) {
    return left.length === 8 ? left : null;
  }

  const right = parseSide(halves[1]);
  if (!right) return null;
  const missing = 8 - (left.length + right.length);
  if (missing < 1) return null;
  return [...left, ...new Array<number>(missing).fill(0), ...right];
}

export function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.split("%")[0].replace(/^\[|\]$/g, "").toLowerCase();

  if (net.isIPv4(normalized)) {
    return isPrivateIpv4Parts(normalized.split(".").map(Number));
  }

  if (net.isIPv6(normalized)) {
    const groups = parseIpv6Groups(normalized);
    if (!groups) return true;

    const allZeroPrefix = groups.slice(0, 5).every((g) => g === 0);
    // :: and ::1
    if (allZeroPrefix && groups[5] === 0 && groups[6] === 0 && (groups[7] === 0 || groups[7] === 1)) {
      return true;
    }
    // IPv4-mapped IPv6 ::ffff:0:0/96 (handles hex ::ffff:7f00:1, ::ffff:a9fe:a9fe, dotted ::ffff:127.0.0.1)
    if (allZeroPrefix && groups[5] === 0xffff) {
      return isPrivateIpv4Parts([
        groups[6] >> 8,
        groups[6] & 0xff,
        groups[7] >> 8,
        groups[7] & 0xff,
      ]);
    }
    // IPv4-compatible IPv6 ::/96
    if (allZeroPrefix && groups[5] === 0) {
      return isPrivateIpv4Parts([
        groups[6] >> 8,
        groups[6] & 0xff,
        groups[7] >> 8,
        groups[7] & 0xff,
      ]);
    }
    // NAT64 64:ff9b::/96
    if (groups[0] === 0x0064 && groups[1] === 0xff9b && groups.slice(2, 6).every((g) => g === 0)) {
      return isPrivateIpv4Parts([
        groups[6] >> 8,
        groups[6] & 0xff,
        groups[7] >> 8,
        groups[7] & 0xff,
      ]);
    }
    // 6to4 2002::/16
    if (groups[0] === 0x2002) {
      return isPrivateIpv4Parts([
        groups[1] >> 8,
        groups[1] & 0xff,
        groups[2] >> 8,
        groups[2] & 0xff,
      ]);
    }
    // Teredo 2001::/32
    if (groups[0] === 0x2001 && groups[1] === 0x0000) return true;
    // Unique local fc00::/7
    if ((groups[0] & 0xfe00) === 0xfc00) return true;
    // Link-local fe80::/10
    if ((groups[0] & 0xffc0) === 0xfe80) return true;
    // Multicast ff00::/8
    if ((groups[0] & 0xff00) === 0xff00) return true;
    return false;
  }

  return true;
}

export interface SsrfValidationResult {
  allowed: boolean;
  reason?: string;
  resolvedIps?: string[];
}

export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string; family: number }>>;

const defaultLookup: DnsLookupFn = (hostname) => dns.lookup(hostname, { all: true });

export async function validateOutboundUrl(
  rawUrl: string,
  options: { resolveDns?: boolean; lookupFn?: DnsLookupFn } = {}
): Promise<SsrfValidationResult> {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    return { allowed: false, reason: "Invalid URL format" };
  }

  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    return { allowed: false, reason: `Disallowed URL scheme: ${parsed.protocol}` };
  }

  if (parsed.username || parsed.password) {
    return { allowed: false, reason: "URLs with embedded credentials are not allowed" };
  }

  const hostname = parsed.hostname.toLowerCase();
  if (BLOCKED_HOSTNAMES.has(hostname) || hostname.endsWith(".local") || hostname.endsWith(".internal")) {
    return { allowed: false, reason: `Blocked internal/metadata hostname: ${hostname}` };
  }

  const bareIp = hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(bareIp)) {
    if (isPrivateOrReservedIp(bareIp)) {
      return { allowed: false, reason: `Blocked private/reserved IP address: ${bareIp}` };
    }
    return { allowed: true, resolvedIps: [bareIp] };
  }

  if (options.resolveDns !== false) {
    try {
      const lookup = options.lookupFn ?? defaultLookup;
      const records = await lookup(hostname);
      if (!records.length) {
        return { allowed: false, reason: "DNS resolution returned no addresses" };
      }
      const ips = records.map((r) => r.address);
      for (const ip of ips) {
        if (isPrivateOrReservedIp(ip)) {
          return { allowed: false, reason: `Hostname resolves to blocked private/reserved IP: ${ip}` };
        }
      }
      return { allowed: true, resolvedIps: ips };
    } catch {
      return { allowed: false, reason: `DNS resolution failed for ${hostname}` };
    }
  }

  return { allowed: true };
}

export interface SafeFetchResponse {
  status: number;
  headers: Record<string, string>;
  body: string;
  finalUrl: string;
}

/**
 * Performs an SSRF-hardened HTTP/HTTPS request:
 * - Resolves DNS once per hop and pins the connection to the validated IP (prevents DNS rebinding)
 * - Validates every redirect hop manually (prevents redirect-based SSRF)
 */
export async function safeOutboundFetch(
  rawUrl: string,
  options: {
    method?: string;
    headers?: Record<string, string>;
    timeoutMs?: number;
    maxRedirects?: number;
    lookupFn?: DnsLookupFn;
  } = {}
): Promise<SafeFetchResponse> {
  const maxRedirects = options.maxRedirects ?? 3;
  const timeoutMs = options.timeoutMs ?? 8000;
  let currentUrl = rawUrl;

  for (let hop = 0; hop <= maxRedirects; hop++) {
    const check = await validateOutboundUrl(currentUrl, {
      resolveDns: true,
      lookupFn: options.lookupFn,
    });
    if (!check.allowed || !check.resolvedIps?.length) {
      throw new Error(`SSRF blocked outbound request: ${check.reason ?? "unresolvable"}`);
    }

    const parsed = new URL(currentUrl);
    const pinnedIp = check.resolvedIps[0];
    const isHttps = parsed.protocol === "https:";
    const port = parsed.port ? Number(parsed.port) : isHttps ? 443 : 80;

    const res = await new Promise<{
      status: number;
      headers: http.IncomingHttpHeaders;
      body: string;
    }>((resolve, reject) => {
      const reqFn = isHttps ? https.request : http.request;
      const req = reqFn(
        {
          host: pinnedIp,
          port,
          path: `${parsed.pathname}${parsed.search}`,
          method: options.method ?? "GET",
          servername: isHttps ? parsed.hostname : undefined,
          headers: {
            ...(options.headers ?? {}),
            Host: parsed.host,
          },
          timeout: timeoutMs,
        },
        (incoming) => {
          const chunks: Buffer[] = [];
          let totalBytes = 0;
          incoming.on("data", (chunk: Buffer) => {
            totalBytes += chunk.length;
            if (totalBytes <= 2 * 1024 * 1024) {
              chunks.push(chunk);
            }
          });
          incoming.on("end", () => {
            resolve({
              status: incoming.statusCode ?? 0,
              headers: incoming.headers,
              body: Buffer.concat(chunks).toString("utf8"),
            });
          });
        }
      );
      req.on("timeout", () => req.destroy(new Error("Outbound request timed out")));
      req.on("error", reject);
      req.end();
    });

    if (res.status >= 300 && res.status < 400 && res.headers.location) {
      if (hop === maxRedirects) {
        throw new Error("SSRF blocked: too many redirects");
      }
      currentUrl = new URL(res.headers.location, currentUrl).toString();
      continue;
    }

    const flatHeaders: Record<string, string> = {};
    for (const [k, v] of Object.entries(res.headers)) {
      if (typeof v === "string") flatHeaders[k.toLowerCase()] = v;
      else if (Array.isArray(v)) flatHeaders[k.toLowerCase()] = v.join(", ");
    }

    return {
      status: res.status,
      headers: flatHeaders,
      body: res.body,
      finalUrl: currentUrl,
    };
  }

  throw new Error("SSRF blocked: redirect loop");
}
