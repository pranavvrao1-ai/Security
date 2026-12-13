// Deliberately SAFE application fixture (negative test cases for false-positive measurement)
import crypto from "node:crypto";

export const STRIPE_PUBLISHABLE = "pk_test_51AbCdEfGhIjKlMnOpQrStUvWxYz123456";
export const NEXT_PUBLIC_SUPABASE_ANON_KEY = "public-anon-key-placeholder";

export const secureCookie = {
  httpOnly: true,
  secure: true,
  sameSite: "lax" as const,
};

export function hashPasswordSafe(password: string, salt: string) {
  return crypto.scryptSync(password, salt, 64).toString("hex");
}

export async function getUserSafe(db: { query: (sql: string, params: unknown[]) => Promise<unknown> }, userId: string) {
  return db.query("SELECT id, email FROM users WHERE id = $1", [userId]);
}

export const safeCors = {
  origin: ["https://app.example.com"],
  credentials: true,
};
