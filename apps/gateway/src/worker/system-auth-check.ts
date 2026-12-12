import {
  decodeBase64Url,
  encodeBase64Url,
  sha256Base64Url,
  type SystemAuthChallenge,
} from "@onenod/protocol";
import { ownedBytes } from "../shared/owned-bytes.js";
import { GatewayHttpError } from "./approval-http.js";

// A claim can already have reached a Mac when a human locks or revokes.
// Never accept a late receipt or imply that the challenge was never sent.
export function interruptSystemChecks(sql: SqlStorage, deviceId?: string): { id: string }[] {
  const affected = sql.exec<{ id: string }>(
    `UPDATE requests SET status = 'error', error_code = 'execution_outcome_unknown',
       authorized_until = NULL
     WHERE status = 'executing' AND action IN ('system.auth.check', 'system.auth')
       AND (? IS NULL OR requester_device_id = ?) RETURNING id`,
    deviceId ?? null, deviceId ?? null,
  ).toArray();
  for (const { id } of affected) {
    sql.exec("UPDATE request_operations SET payload_digest = NULL WHERE request_id = ?", id);
  }
  return affected;
}

const PROTOCOL = "onenod.system.auth.check.v1";
const text = new TextEncoder();

// Accept only a canonical, uncompressed P-256 point. The request signature
// binds this key to the observed application. This is not key attestation.
async function importCheckKey(encoded: string): Promise<CryptoKey> {
  try {
    if (typeof encoded === "string" && encoded.length === 87) {
      const point = decodeBase64Url(encoded);
      if (point.byteLength === 65 && point[0] === 4) {
        return await crypto.subtle.importKey(
          "raw", ownedBytes(point), { name: "ECDH", namedCurve: "P-256" }, false, [],
        );
      }
    }
  } catch {
    // Malformed encodings and invalid curve points have the same response.
  }
  throw new GatewayHttpError("check_public_key_invalid", 400);
}

export async function sealSystemCheck(
  publicKey: string,
  requestId: string,
  deviceId: string,
  bodyHash: string,
): Promise<{ challenge: SystemAuthChallenge; proofDigest: string }> {
  const recipient = await importCheckKey(publicKey);
  const sender = await crypto.subtle.generateKey(
    { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"],
  );
  const senderKey = encodeBase64Url(await crypto.subtle.exportKey("raw", sender.publicKey));
  const binding = text.encode(JSON.stringify([PROTOCOL, requestId, deviceId, bodyHash, senderKey]));
  const shared = await crypto.subtle.deriveBits(
    { name: "ECDH", public: recipient }, sender.privateKey, 256,
  );
  const material = await crypto.subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  new Uint8Array(shared).fill(0);
  const key = await crypto.subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: binding, info: text.encode(PROTOCOL + ".key") },
    material, { name: "AES-GCM", length: 256 }, false, ["encrypt"],
  );
  const iv = crypto.getRandomValues(new Uint8Array(12));
  // The only plaintext is a fresh random challenge. There is no user-supplied
  // content, Vault lookup, command, or reusable application grant.
  const nonce = crypto.getRandomValues(new Uint8Array(32));
  const ciphertext = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: binding }, key, nonce,
  );
  const receiptKey = await crypto.subtle.importKey(
    "raw", nonce, { name: "HMAC", hash: "SHA-256" }, false, ["sign"],
  );
  nonce.fill(0);
  const proof = await crypto.subtle.sign("HMAC", receiptKey, binding);
  return {
    challenge: {
      request_id: requestId,
      sender_key: senderKey,
      iv: encodeBase64Url(iv),
      ciphertext: encodeBase64Url(ciphertext),
    },
    proofDigest: await sha256Base64Url(encodeBase64Url(proof)),
  };
}
