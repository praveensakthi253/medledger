// MedLedger Audit Kit — public API.
//
//   import { AuditKit } from "medledger-audit-kit";
//   const kit = new AuditKit(pgPool, { signingKey, signingPublicKey });
//
// For the hosted HTTP service, see src/service.ts.
export { AuditKit, type AuditKitOptions } from "./kit.ts";
export { PgAuditStore } from "./store.ts";
export { verifyStream } from "./verify.ts";
export { LocalKeySigner, type CheckpointSigner } from "./signer.ts";
export {
  FileCheckpointSink,
  MultiSink,
  readAnchoredCheckpoints,
  reconcileAnchors,
  type CheckpointSink,
  type AnchorReconciliation,
} from "./anchor.ts";
export { sealField, openField, generateDataKey, type SealedField } from "../../src/field-crypto.ts";
export { eventHash, keyIdOf, sha256Hex, signCheckpoint, verifyCheckpointSignature } from "./hash.ts";
export {
  GENESIS_HASH,
  type AuditEvent,
  type Checkpoint,
  type EventInput,
  type Issue,
  type IssueCode,
  type VerifyReport,
} from "./types.ts";
