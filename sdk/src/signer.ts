import { sign, type KeyObject } from "node:crypto";
import { keyIdOf } from "./hash.ts";

/**
 * Abstraction over whatever holds the checkpoint-signing private key. The local
 * implementation uses an in-process Ed25519 key; a production deployment swaps in
 * a KMS/HSM-backed signer that signs without the key ever entering the process.
 * The verifier side is unchanged — it only needs public keys.
 */
export interface CheckpointSigner {
  /** Fingerprint of the public key, stored on each checkpoint so verifiers pick the right key. */
  keyId(): string;
  /** Signs the checkpoint message, returning a base64 Ed25519 signature. */
  sign(message: Buffer): Promise<string>;
}

/** Signs in-process with an Ed25519 key pair held in memory. */
export class LocalKeySigner implements CheckpointSigner {
  private readonly privateKey: KeyObject;
  private readonly id: string;

  constructor(privateKey: KeyObject, publicKey: KeyObject) {
    this.privateKey = privateKey;
    this.id = keyIdOf(publicKey);
  }

  keyId(): string {
    return this.id;
  }

  async sign(message: Buffer): Promise<string> {
    return sign(null, message, this.privateKey).toString("base64");
  }
}

// A KMS-backed signer would implement the same interface, e.g.:
//
//   class KmsSigner implements CheckpointSigner {
//     constructor(private client: KmsClient, private keyArn: string, private id: string) {}
//     keyId() { return this.id; }
//     async sign(message: Buffer) {
//       const { Signature } = await this.client.sign({ KeyId: this.keyArn, Message: message, ... });
//       return Buffer.from(Signature).toString("base64");
//     }
//   }
