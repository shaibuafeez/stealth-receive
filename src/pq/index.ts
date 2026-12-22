// Vendored from erc8441-ts (MIT, SiriusTheMaster), adapted to @noble/curves 1.x and @noble/hashes 1.x. Byte-level API.
// Hex-string wallet layer: ./sdk.ts. Registry commitment: ../commitments.ts.
export { SCHEME_ID } from './constants.js';
export { hybridCombine } from './combiner.js';
export type { CombinerInput } from './combiner.js';
export { StealthError } from './errors.js';
export type { StealthErrorCode } from './errors.js';
export { generateKeys, generateRandomKeys } from './keys.js';
export type { KeyGenOutput } from './keys.js';
export { isValidEncapsulationKey, ML_KEM_1024, ML_KEM_768 } from './kem.js';
export type { Kem } from './kem.js';
export { defineSuite, registeredSuites, registerSuite, SCHEME_3, suiteFor } from './suite.js';
export type { HybridSuite, SuiteDefinition } from './suite.js';
export { decodeMetaAddress, encodeMetaAddress, metaAddressToUri, parseMetaAddressUri } from './meta.js';
export type { MetaAddress } from './meta.js';
export { offsetFromBase, offsetFromSecret, viewTag } from './offset.js';
export { generateStealthAddress } from './sender.js';
export type { GeneratedStealthAddress, TestRandomness } from './sender.js';
export { deriveStealthAddress, deriveStealthKey } from './stealth.js';
export { checkStealthAddress, computeStealthKey, spendKey, stealthKeyFor } from './methods.js';
export { bindScanner, createScanner, normalizeSchemeId, scanAnnouncement, scanAnnouncements } from './scanner.js';
export type { AnnouncementFields, Match, Scanner } from './scanner.js';
export { createReceiver } from './receiver.js';
export type { Receiver, ReceiverKeys } from './receiver.js';
export { createScannerSet, scanLog, selectSuite } from './selection.js';
export type { LogMatch, RegistryEntries, ScannerSet, SuiteChoice } from './selection.js';
export {
  ANNOUNCEMENT_TOPIC,
  decodeAnnouncementLog,
  decodeStealthMetaAddressResult,
  encodeAnnounce,
  encodeRegisterKeys,
  encodeStealthMetaAddressOf,
  erc20TransferMetadata,
  nativeTransferMetadata,
} from './contracts.js';
export type { AnnouncementCall, AnnouncementLog } from './contracts.js';
export { ANNOUNCER, REGISTRY } from './constants.js';
export { deriveKeygenSeed, deriveKeys, SCHEME_NAME } from './derive.js';
export {
  KEY_DERIVATION_MESSAGE,
  createPqReceiver,
  createPqScanner,
  generatePqKeys,
  legacyMasterKeyFromSignature,
  masterKeyCandidatesFromSignature,
  masterKeyFromSignature,
  pqAnnouncementLogFilter,
  safeLogNumber,
  preparePqPayment,
  resolveCommittedMetaAddress,
  scanPqLogs,
  verifyCommittedMetaAddress,
} from './sdk.js';
export type { PqKeys, PqLog, ScanPqOptions, PqPayment, PqScanKeys, PreparedPqPayment, ResolvedMetaAddress } from './sdk.js';
export {
  labelPqAccount,
  PQ_ACCOUNT_FUNCTIONS,
  PQ_ACCOUNT_INTERFACE_ID,
  readPqAccountFacts,
} from './account-facts.js';
export type { PqAccountFacts, PqAccountLabel, PqAccountReport, ReadPqAccountOptions } from './account-facts.js';
export { honestPqLabel, PQ_LABEL_TEXT, receivePqWithLabel } from './receive-flow.js';
export type { PqReceiveLabel, ReceivePqOptions } from './receive-flow.js';
export {
  createLocalPqVerifier,
  DEFAULT_PQ_SCHEMES,
  DEFAULT_PQ_VERIFIER_FLAGS,
  defaultPrecompileCalldata,
  legacyLocalPqVerifier,
  localPqVerifier,
  PQ_SCHEME_SECURITY,
  PqBelow160Error,
  precompilePqVerifier,
  selectPqVerifier,
  verifierCodeHash,
} from './verifier.js';
export type {
  PqSecurityOptions,
  PqSignatureScheme,
  PqVerifier,
  PqVerifierFlags,
  PqVerifyInput,
  PqVerifyResult,
  PrecompileConfig,
} from './verifier.js';
export * from '../commitments.js';
export { createStealthWalletKit, memoryStorage } from './wallet-kit.js';
export type { KitPayment, KitStorage, PreparedSweep, StealthWalletKit, StealthWalletKitOptions, SyncResult } from './wallet-kit.js';
export {
  CLASSICAL_ONLY_NOTE,
  HYBRID_DEFAULT_SCHEMES,
  SCHEME_CLASSIC,
  SCHEME_HYBRID,
  buildHybridRegistration,
  classicKeysFromMaster,
  classicKeysFromPrivate,
  generateHybridKeys,
  hybridAnnouncementLogFilter,
  migrateToHybrid,
  prepareHybridPayment,
  prepareHybridPaymentTo,
  readRegistryEntry,
  recipientFromMetaAddress,
  resolveRecipient,
  scanHybridLogs,
  schemeOfMetaAddress,
} from './hybrid.js';
export type {
  ClassicKeyInput,
  ClassicKeys,
  HybridKeys,
  HybridMigration,
  HybridPayment,
  HybridRecipient,
  HybridScanKeys,
  MigrationStatus,
  PreparedHybridPayment,
  RegistrationTx,
} from './hybrid.js';
export type { KitUnlock } from './wallet-kit.js';
