export interface Envelope {
  version: number;
  algorithm: string;
  key_id: string;
  nonce: string;
  ciphertext: string;
  tag: string;
  created_at: string;
  metadata?: Record<string, unknown>;
}

export declare class SecureConfig {
  constructor(opts?: { keyFile?: string });
  initKey(keyId?: string): string;
  encryptString(plaintext: string, metadata?: Record<string, unknown>): Envelope;
  decryptEnvelope(envelope: Envelope): string;
}
