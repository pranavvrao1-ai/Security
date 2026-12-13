// Deliberately vulnerable Web, API, SSRF, and AI/MCP patterns fixture
import { execSync } from "node:child_process";

export async function getUser(db: { query: (s: string) => Promise<unknown> }, userId: string) {
  return db.query(`SELECT * FROM users WHERE id = '${userId}'`);
}

export function renderHtml(el: HTMLElement, userHtml: string) {
  el.innerHTML = userHtml;
}

export function runDynamic(code: string) {
  return eval(code);
}

export const corsOptions = {
  origin: "*",
  credentials: true,
};

process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";

export async function proxyFetch(req: { body: { url: string } }) {
  return fetch(req.body.url);
}

export function runAgentTool(prompt: string) {
  return execSync(`echo ${prompt}`);
}

export const aiClientConfig = {
  dangerouslyAllowBrowser: true,
};
