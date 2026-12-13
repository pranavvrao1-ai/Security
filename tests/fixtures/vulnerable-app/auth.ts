// Deliberately vulnerable authentication patterns fixture
import crypto from "node:crypto";

export function signToken(payload: object, jwt: { sign: (p: object, s: string) => string }) {
  return jwt.sign(payload, process.env.JWT_SECRET || "hardcoded-fallback-secret");
}

export function decodeWithoutVerify(token: string, jwt: { decode: (t: string) => unknown }) {
  return jwt.decode(token);
}

export const cookieConfig = {
  httpOnly: false,
  secure: false,
};

export function hashPasswordWeak(password: string) {
  return crypto.createHash("md5").update(password).digest("hex");
}
