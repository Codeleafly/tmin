/**
 * Worker RFC 6238 HMAC-SHA1 TOTP generation & verification using Web Crypto (zero node:* imports).
 */
import {
  base32Encode,
  base32Decode,
  counterBytes,
  hotpTruncate,
  totpCounter,
  normalizeTotpCode,
  constantTimeStrEq,
  buildOtpAuthUri,
} from "../../../packages/shared/src/totp";
import { randomBytes } from "./crypto";

export { buildOtpAuthUri };

export function generateTotpSecret(): string {
  return base32Encode(randomBytes(20));
}

export async function totpCodeForStep(secret: string, step: number): Promise<string> {
  const keyBytes = base32Decode(secret);
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, counterBytes(step));
  return hotpTruncate(new Uint8Array(sig), 6);
}

export async function verifyTotpCode(secret: string, rawCode: unknown, nowMs = Date.now(), window = 1): Promise<boolean> {
  const code = normalizeTotpCode(rawCode);
  if (!/^\d{6}$/.test(code)) return false;
  const step = totpCounter(nowMs, 30);
  try {
    for (let offset = -window; offset <= window; offset++) {
      const expected = await totpCodeForStep(secret, step + offset);
      if (constantTimeStrEq(code, expected)) return true;
    }
  } catch {
    return false;
  }
  return false;
}
