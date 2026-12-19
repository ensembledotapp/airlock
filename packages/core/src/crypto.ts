/**
 * Standalone AES-256-GCM credential encryptor for Airlock OSS.
 * Hosts (such as Ensemble) can swap in their own KMS / envelope encryptor via `AirlockEncryptor`.
 */
import { createCipheriv, createDecipheriv, createHash, randomBytes } from "node:crypto";

export interface AirlockEncryptor {
  encrypt(plaintext: string): Promise<string> | string;
  decrypt(ciphertext: string): Promise<string> | string;
}

export class AesGcmEncryptor implements AirlockEncryptor {
  private readonly key: Buffer;

  constructor(secretMaterial: string | Buffer) {
    this.key =
      Buffer.isBuffer(secretMaterial) && secretMaterial.length === 32
        ? secretMaterial
        : createHash("sha256").update(secretMaterial).digest();
  }

  encrypt(plaintext: string): string {
    const iv = randomBytes(12);
    const cipher = createCipheriv("aes-256-gcm", this.key, iv);
    const enc = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
    const tag = cipher.getAuthTag();
    return `v1:${iv.toString("base64")}:${tag.toString("base64")}:${enc.toString("base64")}`;
  }

  decrypt(ciphertext: string): string {
    const parts = ciphertext.split(":");
    if (parts.length !== 4 || parts[0] !== "v1") {
      throw new Error("Invalid Airlock ciphertext format.");
    }
    const iv = Buffer.from(parts[1]!, "base64");
    const tag = Buffer.from(parts[2]!, "base64");
    const enc = Buffer.from(parts[3]!, "base64");
    const decipher = createDecipheriv("aes-256-gcm", this.key, iv);
    decipher.setAuthTag(tag);
    return Buffer.concat([decipher.update(enc), decipher.final()]).toString("utf8");
  }
}
