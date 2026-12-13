const SECRET_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: "PRIVATE_KEY", regex: /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g },
  { name: "AWS_ACCESS_KEY", regex: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { name: "GITHUB_TOKEN", regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,255}\b/g },
  { name: "GITHUB_FINE_GRAINED", regex: /\bgithub_pat_[A-Za-z0-9_]{22,255}\b/g },
  { name: "OPENAI_KEY", regex: /\bsk-(?:proj-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g },
  { name: "ANTHROPIC_KEY", regex: /\bsk-ant-[A-Za-z0-9_-]{20,}\b/g },
  { name: "STRIPE_SECRET", regex: /\b(sk|rk)_(live|test)_[A-Za-z0-9]{16,}\b/g },
  { name: "SLACK_TOKEN", regex: /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g },
  { name: "SUPABASE_SERVICE_ROLE", regex: /\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g },
  { name: "GENERIC_BEARER", regex: /(Bearer\s+)[A-Za-z0-9._-]{16,}/gi },
  {
    name: "CONNECTION_STRING_PASSWORD",
    regex: /((?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:)([^@\s]+)(@)/gi,
  },
  {
    name: "ASSIGNED_SECRET",
    regex: /((?:api[_-]?key|secret|password|passwd|token|private[_-]?key|client[_-]?secret|jwt[_-]?secret)\s*[:=]\s*["'])([^"'\r\n]{6,})(["'])/gi,
  },
];

/**
 * Redacts sensitive credential values while preserving enough context
 * (prefix/suffix or structure) for developers to locate and rotate them.
 */
export function redactSecrets(input: string): string {
  if (!input) return input;
  let output = input;

  for (const { name, regex } of SECRET_PATTERNS) {
    output = output.replace(regex, (...args) => {
      const fullMatch = args[0] as string;
      if (name === "CONNECTION_STRING_PASSWORD" && args.length >= 4) {
        return `${args[1]}[REDACTED]${args[3]}`;
      }
      if (name === "ASSIGNED_SECRET" && args.length >= 4) {
        const val = String(args[2]);
        const masked = val.length > 8 ? `${val.slice(0, 3)}...[REDACTED]` : "[REDACTED]";
        return `${args[1]}${masked}${args[3]}`;
      }
      if (name === "GENERIC_BEARER" && args.length >= 2) {
        return `${args[1]}[REDACTED]`;
      }
      if (name === "PRIVATE_KEY") {
        return "[REDACTED_PRIVATE_KEY]";
      }
      if (fullMatch.length > 10) {
        return `${fullMatch.slice(0, 4)}...[REDACTED_${name}]`;
      }
      return `[REDACTED_${name}]`;
    });
  }

  return output;
}

export function redactObject<T>(obj: T): T {
  if (typeof obj === "string") {
    return redactSecrets(obj) as unknown as T;
  }
  if (Array.isArray(obj)) {
    return obj.map((item) => redactObject(item)) as unknown as T;
  }
  if (obj && typeof obj === "object") {
    const result: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(obj as Record<string, unknown>)) {
      if (/password|secret|token|privatekey|apikey|credential/i.test(key) && typeof value === "string") {
        result[key] = "[REDACTED]";
      } else {
        result[key] = redactObject(value);
      }
    }
    return result as T;
  }
  return obj;
}
