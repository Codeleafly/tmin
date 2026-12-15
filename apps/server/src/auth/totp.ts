/**
 * RFC 6238 HMAC-SHA1 TOTP generation and verification using node:crypto.
 */
import { createHmac, randomBytes } from "node:crypto";
import {
  base32Encode,
  base32Decode,
  counterBytes,
  hotpTruncate,
  totpCounter,
  normalizeTotpCode,
  constantTimeStrEq,
  buildOtpAuthUri,
} from "../../../../packages/shared/src/index";

export { buildOtpAuthUri };

export function generateTotpSecret(): string {
  return base32Encode(randomBytes(20));
}

export function totpCodeForStep(secret: string, step: number): string {
  const key = base32Decode(secret);
  const msg = counterBytes(step);
  const digest = createHmac("sha1", key).update(msg).digest();
  return hotpTruncate(new Uint8Array(digest), 6);
}

export function verifyTotpCode(secret: string, rawCode: unknown, nowMs = Date.now(), window = 1): boolean {
  const code = normalizeTotpCode(rawCode);
  if (!/^\d{6}$/.test(code)) return false;
  const step = totpCounter(nowMs, 30);
  try {
    for (let offset = -window; offset <= window; offset++) {
      const expected = totpCodeForStep(secret, step + offset);
      if (constantTimeStrEq(code, expected)) return true;
    }
  } catch {
    return false;
  }
  return false;
}
