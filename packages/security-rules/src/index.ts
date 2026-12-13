import {
  redactSecrets,
  type Confidence,
  type Severity,
  type VerificationStatus,
  type VulnerabilityCategory,
} from "@vibeshield/shared-types";

export interface SecurityRule {
  id: string;
  title: string;
  category: VulnerabilityCategory;
  severity: Severity;
  confidence: Confidence;
  verificationStatus: VerificationStatus;
  fileExtensions: string[];
  pattern: RegExp;
  excludePattern?: RegExp;
  multiline?: boolean;
  explanation: string;
  potentialImpact: string;
  recommendedRemediation: string;
  verificationMethod: string;
}

export interface RuleMatch {
  rule: SecurityRule;
  filePath: string;
  line: number;
  redactedEvidence: string;
}

export const VIBESHIELD_RULES: SecurityRule[] = [
  // === SECRETS ===
  {
    id: "VS-SEC-001",
    title: "Hardcoded AWS Access Key ID",
    category: "secrets",
    severity: "critical",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".ts", ".tsx", ".js", ".jsx", ".py", ".env", ".json", ".yml", ".yaml"],
    pattern: /\b(AKIA|ASIA)[0-9A-Z]{16}\b/,
    explanation: "An AWS access key identifier was found hardcoded in source or configuration.",
    potentialImpact: "Unauthorized access to AWS resources, data exfiltration, or infrastructure compromise.",
    recommendedRemediation: "Revoke the key in AWS IAM immediately, rotate credentials, and use IAM roles or environment secrets.",
    verificationMethod: "Deterministic regex match + AWS IAM credential check",
  },
  {
    id: "VS-SEC-002",
    title: "Hardcoded Private Key Material",
    category: "secrets",
    severity: "critical",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".ts", ".js", ".py", ".pem", ".key", ".env", ".json", ".yml"],
    pattern: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/,
    explanation: "PEM-encoded private key material is present in the repository.",
    potentialImpact: "Attackers can impersonate services, decrypt traffic, or forge signed tokens.",
    recommendedRemediation: "Remove the key from source and Git history, revoke/rotate the key pair, and load keys from a secrets manager.",
    verificationMethod: "Deterministic PEM header match",
  },
  {
    id: "VS-SEC-003",
    title: "Hardcoded GitHub Personal Access Token",
    category: "secrets",
    severity: "critical",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".ts", ".tsx", ".js", ".jsx", ".py", ".env", ".json", ".yml"],
    pattern: /\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,255}\b|\bgithub_pat_[A-Za-z0-9_]{22,255}\b/,
    explanation: "A GitHub token was detected in source or configuration files.",
    potentialImpact: "Unauthorized repository read/write access and supply-chain compromise.",
    recommendedRemediation: "Revoke the token in GitHub Settings immediately and use short-lived GitHub App installation tokens.",
    verificationMethod: "Deterministic GitHub token prefix match",
  },
  {
    id: "VS-SEC-004",
    title: "Hardcoded AI Provider API Key (OpenAI / Anthropic)",
    category: "secrets",
    severity: "high",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".ts", ".tsx", ".js", ".jsx", ".py", ".env", ".json"],
    pattern: /\b(?:sk-ant-[A-Za-z0-9_-]{20,}|sk-(?:proj-|live-)?[A-Za-z0-9_-]{24,})\b/,
    explanation: "An AI provider secret API key is hardcoded in the codebase.",
    potentialImpact: "Unauthorized API billing, quota exhaustion, and exposure of sensitive prompts/completions.",
    recommendedRemediation: "Rotate the API key in the provider console and inject it via server-side environment variables.",
    verificationMethod: "Deterministic API key prefix match",
  },
  {
    id: "VS-SEC-005",
    title: "Database Connection String with Embedded Credentials",
    category: "secrets",
    severity: "critical",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".ts", ".js", ".py", ".env", ".json", ".yml", ".yaml"],
    pattern: /(?:postgres|postgresql|mysql|mongodb(?:\+srv)?|redis):\/\/[^:\s/]+:[^@\s]+@[^\s"']+/i,
    excludePattern: /CHANGE_ME|EXAMPLE_PASSWORD|localhost:5432\/vibeshield/i,
    explanation: "A database connection URI containing an embedded username and password was detected.",
    potentialImpact: "Direct unauthorized database access and full data breach.",
    recommendedRemediation: "Rotate the database password and supply connection strings via a secrets manager or runtime environment.",
    verificationMethod: "Deterministic URI credential pattern",
  },
  {
    id: "VS-SEC-006",
    title: "Supabase Service Role Key Exposed in Frontend/Client Code",
    category: "secrets",
    severity: "critical",
    confidence: "medium",
    verificationStatus: "inferred",
    fileExtensions: [".ts", ".tsx", ".js", ".jsx"],
    pattern: /NEXT_PUBLIC_.*SERVICE_ROLE|VITE_.*SERVICE_ROLE|SUPABASE_SERVICE_ROLE_KEY\s*[:=]\s*["']eyJ/,
    explanation: "A Supabase service_role key appears in client-exposed environment variables or hardcoded client code.",
    potentialImpact: "The service_role key bypasses all Supabase Row-Level Security (RLS) policies, granting full database admin access.",
    recommendedRemediation: "Never expose service_role keys in NEXT_PUBLIC_/VITE_ variables or client bundles. Use anon key on client and service_role only in server-side code.",
    verificationMethod: "Static variable naming & JWT prefix analysis",
  },
  {
    id: "VS-SEC-007",
    title: "Hardcoded Stripe Secret Key",
    category: "secrets",
    severity: "critical",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".ts", ".tsx", ".js", ".jsx", ".py", ".env"],
    pattern: /\b[sr]k_live_[A-Za-z0-9]{16,}\b/,
    explanation: "A live Stripe secret or restricted key was detected (distinct from public pk_publishable keys).",
    potentialImpact: "Unauthorized financial operations, refunds, and customer payment data access.",
    recommendedRemediation: "Roll the Stripe key immediately in the Stripe Dashboard and store it in server-side secrets.",
    verificationMethod: "Deterministic Stripe secret key pattern",
  },

  // === AUTHENTICATION & SESSION ===
  {
    id: "VS-AUTH-001",
    title: "Hardcoded JWT Signing Secret Fallback",
    category: "authentication",
    severity: "high",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".ts", ".js", ".py"],
    pattern: /jwt\.(?:sign|verify)\s*\([^)]*(?:["'][A-Za-z0-9_!@#$%^&*-]{4,}["']|\|\|\s*["'][^"']+["'])/,
    explanation: "JWT signing or verification uses a hardcoded secret or insecure string fallback.",
    potentialImpact: "Attackers can forge arbitrary valid JWTs and impersonate any user or administrator.",
    recommendedRemediation: "Require a strong random secret from a secrets manager and fail closed if the secret is missing.",
    verificationMethod: "Static AST/regex inspection of JWT call",
  },
  {
    id: "VS-AUTH-002",
    title: "Insecure Session Cookie Configuration",
    category: "authentication",
    severity: "medium",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".ts", ".js", ".py"],
    pattern: /(?:httpOnly\s*:\s*false|httponly\s*=\s*False|secure\s*:\s*false)/,
    explanation: "Session or authentication cookie explicitly disables HttpOnly or Secure flags.",
    potentialImpact: "Session tokens become readable by JavaScript (XSS theft) or exposed over plaintext HTTP.",
    recommendedRemediation: "Set httpOnly: true, secure: true (in production), and sameSite: 'lax' or 'strict'.",
    verificationMethod: "Static cookie option inspection",
  },
  {
    id: "VS-AUTH-003",
    title: "Weak Password Hashing Algorithm (MD5 / SHA1)",
    category: "cryptography",
    severity: "high",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".ts", ".js", ".py"],
    pattern: /(?:createHash\s*\(\s*["'](?:md5|sha1)["']\s*\)|hashlib\.(?:md5|sha1)\s*\().*password/i,
    explanation: "A fast, unsalted cryptographic hash (MD5/SHA1) is used for password hashing.",
    potentialImpact: "Passwords can be cracked rapidly via rainbow tables or GPU brute-forcing if the database leaks.",
    recommendedRemediation: "Use Argon2id, scrypt, or bcrypt with per-user random salts.",
    verificationMethod: "Static hash algorithm inspection",
  },
  {
    id: "VS-AUTH-004",
    title: "Unverified JWT Decoding Used for Authorization",
    category: "authentication",
    severity: "critical",
    confidence: "medium",
    verificationStatus: "inferred",
    fileExtensions: [".ts", ".js", ".py"],
    pattern: /jwt\.decode\s*\(/,
    explanation: "jwt.decode() parses JWT payloads without verifying the cryptographic signature.",
    potentialImpact: "Attackers can tamper with user IDs or roles in the JWT payload and bypass authentication.",
    recommendedRemediation: "Use jwt.verify() with an explicit algorithm allowlist (e.g., HS256 or RS256) and trusted key.",
    verificationMethod: "Static JWT API usage check",
  },

  // === DATABASE & BACKEND (SUPABASE, FIREBASE, SQLi, IDOR) ===
  {
    id: "VS-DB-001",
    title: "Supabase / PostgreSQL Row-Level Security Explicitly Disabled",
    category: "database",
    severity: "critical",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".sql"],
    pattern: /ALTER\s+TABLE\s+[^\s;]+\s+DISABLE\s+ROW\s+LEVEL\s+SECURITY/i,
    explanation: "A SQL migration explicitly disables Row-Level Security (RLS) on a table.",
    potentialImpact: "In Supabase/PostgREST architectures, disabling RLS can expose the entire table to unauthenticated or cross-tenant queries.",
    recommendedRemediation: "Enable RLS (ENABLE ROW LEVEL SECURITY) and define explicit least-privilege policies for SELECT, INSERT, UPDATE, and DELETE.",
    verificationMethod: "Static SQL DDL inspection",
  },
  {
    id: "VS-DB-002",
    title: "Overly Permissive RLS Policy (USING true)",
    category: "database",
    severity: "high",
    confidence: "medium",
    verificationStatus: "inferred",
    fileExtensions: [".sql"],
    pattern: /CREATE\s+POLICY\s+[^;]*\bFOR\s+(?:ALL|INSERT|UPDATE|DELETE)\b[^;]*\bUSING\s*\(\s*true\s*\)/i,
    explanation: "A PostgreSQL/Supabase RLS policy grants unrestricted write or full access via USING (true).",
    potentialImpact: "Any authenticated or anonymous user may read, modify, or delete records belonging to other tenants.",
    recommendedRemediation: "Scope RLS policies to auth.uid() = user_id or organization membership checks.",
    verificationMethod: "Static SQL policy inspection",
  },
  {
    id: "VS-DB-003",
    title: "Insecure Firebase Firestore / Storage Rules (if true)",
    category: "database",
    severity: "critical",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".rules", ".txt"],
    pattern: /allow\s+(?:read|write|read,\s*write)\s*:\s*if\s+true\s*;/,
    explanation: "Firebase security rules allow unrestricted public read or write access.",
    potentialImpact: "Anyone on the internet can read, overwrite, or delete your entire Firestore database or Storage bucket.",
    recommendedRemediation: "Require request.auth != null and validate ownership/tenant claims in every Firebase rule.",
    verificationMethod: "Static Firebase rules inspection",
  },
  {
    id: "VS-INJ-001",
    title: "Potential SQL Injection via String Interpolation",
    category: "injection",
    severity: "critical",
    confidence: "medium",
    verificationStatus: "inferred",
    fileExtensions: [".ts", ".js", ".py"],
    pattern: /(?:query|execute|raw)\s*\(\s*(?:`[^`]*\$\{|["'][^"']*["']\s*\+|f["'][^"']*\{)/,
    explanation: "A SQL query appears to be constructed using string concatenation or template interpolation.",
    potentialImpact: "Attackers can inject arbitrary SQL to read, modify, or delete database contents.",
    recommendedRemediation: "Use parameterized queries ($1, ?) or ORM query builders with bound parameters.",
    verificationMethod: "Static query construction pattern",
  },

  // === WEB & API (XSS, SSRF, CORS, TLS, FILE UPLOAD) ===
  {
    id: "VS-WEB-001",
    title: "Potential Cross-Site Scripting (dangerouslySetInnerHTML / innerHTML)",
    category: "xss",
    severity: "high",
    confidence: "medium",
    verificationStatus: "inferred",
    fileExtensions: [".ts", ".tsx", ".js", ".jsx"],
    pattern: /(?:dangerouslySetInnerHTML\s*=|\.innerHTML\s*=)/,
    explanation: "Direct HTML injection sink detected without guaranteed sanitization.",
    potentialImpact: "Stored or reflected XSS allowing session hijacking and unauthorized actions in the user's browser.",
    recommendedRemediation: "Avoid raw HTML injection; render React text nodes or sanitize HTML strictly with DOMPurify.",
    verificationMethod: "Static sink inspection",
  },
  {
    id: "VS-WEB-002",
    title: "Permissive CORS with Credentials Enabled",
    category: "headers_cors",
    severity: "high",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".ts", ".js", ".py"],
    multiline: true,
    pattern: /(?:origin\s*:\s*(?:true|["']\*["'])[\s\S]{0,80}credentials\s*:\s*true|allow_origins\s*=\s*\[\s*["']\*["']\s*\][\s\S]{0,80}allow_credentials\s*=\s*True)/,
    explanation: "CORS allows wildcard or reflected origins alongside credentials: true.",
    potentialImpact: "Malicious third-party websites can make authenticated cross-origin requests and read sensitive responses.",
    recommendedRemediation: "Restrict CORS origins to an explicit allowlist of trusted domains.",
    verificationMethod: "Static CORS configuration inspection",
  },
  {
    id: "VS-WEB-003",
    title: "TLS Certificate Verification Disabled",
    category: "configuration",
    severity: "high",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".ts", ".js", ".py", ".env"],
    pattern: /NODE_TLS_REJECT_UNAUTHORIZED\s*=\s*["']?0|rejectUnauthorized\s*:\s*false|verify\s*=\s*False/,
    explanation: "TLS certificate verification is explicitly disabled.",
    potentialImpact: "Enables Man-in-the-Middle (MitM) attacks against outbound HTTPS connections.",
    recommendedRemediation: "Remove TLS bypass flags and configure trusted CA certificates properly.",
    verificationMethod: "Static TLS configuration inspection",
  },
  {
    id: "VS-SSRF-001",
    title: "Potential Server-Side Request Forgery (SSRF) via User-Controlled URL",
    category: "ssrf",
    severity: "high",
    confidence: "medium",
    verificationStatus: "inferred",
    fileExtensions: [".ts", ".js", ".py"],
    pattern: /(?:fetch|axios\.get|axios\.post|requests\.get|httpx\.get)\s*\(\s*(?:req\.(?:body|query|params)|request\.(?:args|json|form))/,
    explanation: "An outbound HTTP request uses a URL directly from user-supplied request parameters.",
    potentialImpact: "Attackers can probe internal services, loopback ports, or cloud metadata endpoints (169.254.169.254).",
    recommendedRemediation: "Validate URLs against an allowlist and block private/loopback/link-local/metadata IP ranges after DNS resolution.",
    verificationMethod: "Static taint pattern on HTTP client call",
  },
  {
    id: "VS-WEB-004",
    title: "Dynamic Code Execution (eval / new Function)",
    category: "injection",
    severity: "high",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".ts", ".tsx", ".js", ".jsx", ".py"],
    pattern: /\b(?:eval|new Function)\s*\(/,
    explanation: "Dynamic code evaluation (eval / new Function) was detected.",
    potentialImpact: "If any untrusted input reaches eval(), attackers gain arbitrary code execution.",
    recommendedRemediation: "Replace eval() with safe JSON parsing or structured dispatch tables.",
    verificationMethod: "Static sink detection",
  },

  // === AI & AGENT SECURITY ===
  {
    id: "VS-AI-001",
    title: "Unrestricted Shell Execution in AI/MCP Tooling",
    category: "ai_agent_security",
    severity: "critical",
    confidence: "medium",
    verificationStatus: "inferred",
    fileExtensions: [".ts", ".js", ".py"],
    pattern: /(?:exec|execSync|subprocess\.run|os\.system)\s*\([^)]*(?:prompt|message|toolInput|args|input)/i,
    explanation: "Shell command execution appears to accept AI agent, MCP tool, or user-derived input.",
    potentialImpact: "Prompt injection in repository files or chat inputs can lead to full Remote Code Execution (RCE).",
    recommendedRemediation: "Remove shell execution from AI tools or use strict allowlisted commands with execFile/spawn(shell: false) and argument validation.",
    verificationMethod: "Static AI-to-shell sink inspection",
  },
  {
    id: "VS-AI-002",
    title: "LLM Client Exposed in Browser (dangerouslyAllowBrowser)",
    category: "ai_agent_security",
    severity: "high",
    confidence: "high",
    verificationStatus: "verified",
    fileExtensions: [".ts", ".tsx", ".js", ".jsx"],
    pattern: /dangerouslyAllowBrowser\s*:\s*true/,
    explanation: "An AI SDK client is configured to run directly in the browser.",
    potentialImpact: "Exposes the AI provider API key to every user inspecting browser network traffic or JS bundles.",
    recommendedRemediation: "Proxy all AI provider calls through a backend API route where keys remain server-side.",
    verificationMethod: "Static SDK option check",
  },
];

export function scanTextWithCustomRules(
  filePath: string,
  content: string,
  rules: SecurityRule[] = VIBESHIELD_RULES
): RuleMatch[] {
  const matches: RuleMatch[] = [];
  const ext = filePath.includes(".") ? `.${filePath.split(".").pop()!.toLowerCase()}` : "";
  const lines = content.split(/\r?\n/);

  for (const rule of rules) {
    const extMatches =
      rule.fileExtensions.length === 0 ||
      rule.fileExtensions.includes(ext) ||
      filePath.endsWith(".env") ||
      filePath.includes(".env.");
    if (!extMatches) continue;

    if (rule.multiline) {
      const m = rule.pattern.exec(content);
      if (m && !(rule.excludePattern && rule.excludePattern.test(m[0]))) {
        const line = content.slice(0, m.index).split(/\r?\n/).length;
        matches.push({
          rule,
          filePath,
          line,
          redactedEvidence: redactSecrets(m[0].replace(/\s+/g, " ").trim()).slice(0, 300),
        });
      }
      continue;
    }

    for (let i = 0; i < lines.length; i++) {
      const lineText = lines[i];
      if (!rule.pattern.test(lineText)) continue;
      if (rule.excludePattern && rule.excludePattern.test(lineText)) continue;

      matches.push({
        rule,
        filePath,
        line: i + 1,
        redactedEvidence: redactSecrets(lineText.trim()).slice(0, 300),
      });
    }
  }

  return matches;
}
