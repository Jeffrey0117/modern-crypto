/**
 * @modern-crypto/core
 *
 * Modern cryptographic utilities - UUID, hashing, encryption using Web Crypto API
 *
 * 功能：
 * - UUID: v1, v4, v5, v7 產生與驗證
 * - Hash: SHA-1, SHA-256, SHA-384, SHA-512, MD5
 * - AES: GCM, CBC, CTR 模式加解密
 * - HMAC: 訊息驗證碼
 */

// ============================================================================
// UUID
// ============================================================================

export {
  // 產生函數
  v1 as uuidv1,
  v4 as uuidv4,
  v5 as uuidv5,
  v7 as uuidv7,
  // 工具函數
  validate as uuidValidate,
  version as uuidVersion,
  parse as uuidParse,
  stringify as uuidStringify,
  extractTime as uuidExtractTime,
  // 常數
  NAMESPACE_DNS,
  NAMESPACE_URL,
  NAMESPACE_OID,
  NAMESPACE_X500,
  NIL as UUID_NIL,
  MAX as UUID_MAX,
  // 型別
  type V1Options,
} from './uuid/index.js';

// ============================================================================
// Hash
// ============================================================================

export {
  // 非同步函數
  sha1,
  sha256,
  sha384,
  sha512,
  md5,
  hash,
  // 同步函數
  sha1Sync,
  sha256Sync,
  sha384Sync,
  sha512Sync,
  md5Sync,
  hashSync,
  // 串流
  createHash,
  // 型別
  type HashAlgorithm,
  type HashOptions,
  type OutputFormat,
} from './hash/index.js';

// ============================================================================
// AES
// ============================================================================

export {
  // 加密
  encrypt,
  encryptBytes,
  encryptString,
  encryptWithPassword,
  // 解密
  decrypt,
  decryptBytes,
  decryptString,
  decryptWithPassword,
  // 金鑰
  generateKey as generateAesKey,
  generateKeyBytes as generateAesKeyBytes,
  deriveKey,
  // 型別
  type AesMode,
  type AesKeyLength,
  type EncryptResult,
  type EncryptResultBinary,
  type EncryptOptions,
  type DecryptOptions,
} from './aes/index.js';

// ============================================================================
// HMAC
// ============================================================================

export {
  // HMAC 函數
  hmac,
  hmacSync,
  hmacSha256,
  hmacSha256Sync,
  hmacSha512,
  hmacSha512Sync,
  // 驗證
  verify as hmacVerify,
  verifySync as hmacVerifySync,
  // 金鑰
  generateKey as generateHmacKey,
  generateKeyBytes as generateHmacKeyBytes,
  // 型別
  type HmacAlgorithm,
  type HmacOptions,
} from './hmac/index.js';
