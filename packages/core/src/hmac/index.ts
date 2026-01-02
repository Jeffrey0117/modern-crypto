/**
 * HMAC 模組 - 使用 Web Crypto API
 *
 * HMAC (Hash-based Message Authentication Code)
 * 用於驗證訊息的完整性和真實性
 */

import { createHmac as nodeCreateHmac, type BinaryLike } from 'node:crypto';

// ============================================================================
// 型別定義
// ============================================================================

/** HMAC 支援的雜湊演算法 */
export type HmacAlgorithm = 'sha1' | 'sha256' | 'sha384' | 'sha512';

/** 輸出格式 */
export type OutputFormat = 'hex' | 'base64' | 'buffer';

/** 二進位資料輸入型別 */
export type BinaryInput = string | Uint8Array | ArrayBuffer;

export interface HmacOptions {
  /** 輸出格式，預設 'hex' */
  format?: OutputFormat;
}

// ============================================================================
// 工具函數
// ============================================================================

/**
 * 將資料轉換為 Uint8Array
 */
function toUint8Array(data: BinaryInput): Uint8Array {
  if (typeof data === 'string') {
    return new TextEncoder().encode(data);
  }
  if (data instanceof Uint8Array) {
    return data;
  }
  if (data instanceof ArrayBuffer) {
    return new Uint8Array(data);
  }
  return new Uint8Array(data);
}

/**
 * 將 Uint8Array 轉換為 ArrayBuffer (解決 SharedArrayBuffer 型別問題)
 */
function toArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  // 複製到新的 ArrayBuffer 避免 SharedArrayBuffer 型別問題
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return buffer;
}

/**
 * 取得 Web Crypto 演算法名稱
 */
function getWebCryptoAlgorithm(
  algorithm: HmacAlgorithm
): 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512' {
  switch (algorithm) {
    case 'sha1':
      return 'SHA-1';
    case 'sha256':
      return 'SHA-256';
    case 'sha384':
      return 'SHA-384';
    case 'sha512':
      return 'SHA-512';
    default:
      throw new Error(`Unknown algorithm: ${algorithm}`);
  }
}

/**
 * 格式化輸出
 */
function formatOutput(
  buffer: ArrayBuffer,
  format: OutputFormat
): string | Uint8Array {
  const bytes = new Uint8Array(buffer);

  switch (format) {
    case 'hex': {
      let hex = '';
      for (let i = 0; i < bytes.length; i++) {
        hex += bytes[i].toString(16).padStart(2, '0');
      }
      return hex;
    }
    case 'base64':
      return Buffer.from(bytes).toString('base64');
    case 'buffer':
      return bytes;
    default:
      throw new Error(`Unknown format: ${format}`);
  }
}

// ============================================================================
// HMAC 函數
// ============================================================================

/**
 * 計算 HMAC
 *
 * @param algorithm - 雜湊演算法
 * @param key - 密鑰
 * @param data - 要驗證的資料
 * @param options - 選項
 * @returns HMAC 值
 *
 * @example
 * ```typescript
 * const mac = await hmac('sha256', 'secret-key', 'message');
 * console.log(mac); // hex string
 * ```
 */
export async function hmac(
  algorithm: HmacAlgorithm,
  key: BinaryInput,
  data: BinaryInput,
  options?: HmacOptions
): Promise<string | Uint8Array> {
  const format = options?.format ?? 'hex';
  const keyBytes = toUint8Array(key);
  const dataBytes = toUint8Array(data);
  const webAlgorithm = getWebCryptoAlgorithm(algorithm);

  // 匯入金鑰
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'HMAC', hash: webAlgorithm },
    false,
    ['sign']
  );

  // 計算 HMAC
  const signature = await crypto.subtle.sign('HMAC', cryptoKey, toArrayBuffer(dataBytes));

  return formatOutput(signature, format);
}

/**
 * 同步計算 HMAC
 */
export function hmacSync(
  algorithm: HmacAlgorithm,
  key: string | BinaryLike,
  data: string | BinaryLike,
  options?: HmacOptions
): string | Buffer {
  const format = options?.format ?? 'hex';
  const mac = nodeCreateHmac(algorithm, key).update(data).digest();

  switch (format) {
    case 'hex':
      return mac.toString('hex');
    case 'base64':
      return mac.toString('base64');
    case 'buffer':
      return mac;
    default:
      throw new Error(`Unknown format: ${format}`);
  }
}

// ============================================================================
// 便捷函數
// ============================================================================

/**
 * HMAC-SHA256
 */
export async function hmacSha256(
  key: BinaryInput,
  data: BinaryInput,
  options?: HmacOptions
): Promise<string | Uint8Array> {
  return hmac('sha256', key, data, options);
}

/**
 * HMAC-SHA256（同步）
 */
export function hmacSha256Sync(
  key: string | BinaryLike,
  data: string | BinaryLike,
  options?: HmacOptions
): string | Buffer {
  return hmacSync('sha256', key, data, options);
}

/**
 * HMAC-SHA512
 */
export async function hmacSha512(
  key: BinaryInput,
  data: BinaryInput,
  options?: HmacOptions
): Promise<string | Uint8Array> {
  return hmac('sha512', key, data, options);
}

/**
 * HMAC-SHA512（同步）
 */
export function hmacSha512Sync(
  key: string | BinaryLike,
  data: string | BinaryLike,
  options?: HmacOptions
): string | Buffer {
  return hmacSync('sha512', key, data, options);
}

// ============================================================================
// HMAC 驗證
// ============================================================================

/**
 * 驗證 HMAC（常數時間比較，防止時序攻擊）
 *
 * @param algorithm - 雜湊演算法
 * @param key - 密鑰
 * @param data - 資料
 * @param expectedMac - 預期的 HMAC 值
 * @returns 是否匹配
 */
export async function verify(
  algorithm: HmacAlgorithm,
  key: BinaryInput,
  data: BinaryInput,
  expectedMac: string | Uint8Array
): Promise<boolean> {
  const keyBytes = toUint8Array(key);
  const dataBytes = toUint8Array(data);
  const webAlgorithm = getWebCryptoAlgorithm(algorithm);

  // 匯入金鑰
  const cryptoKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    { name: 'HMAC', hash: webAlgorithm },
    false,
    ['verify']
  );

  // 轉換預期值
  let expectedBytes: Uint8Array;
  if (typeof expectedMac === 'string') {
    // 假設是 hex 格式
    const hex = expectedMac;
    expectedBytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < expectedBytes.length; i++) {
      expectedBytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    }
  } else {
    expectedBytes = expectedMac;
  }

  // 驗證（Web Crypto 使用常數時間比較）
  return crypto.subtle.verify('HMAC', cryptoKey, toArrayBuffer(expectedBytes), toArrayBuffer(dataBytes));
}

/**
 * 同步驗證 HMAC
 */
export function verifySync(
  algorithm: HmacAlgorithm,
  key: string | BinaryLike,
  data: string | BinaryLike,
  expectedMac: string | Buffer
): boolean {
  const computed = hmacSync(algorithm, key, data, {
    format: typeof expectedMac === 'string' ? 'hex' : 'buffer',
  });

  // 常數時間比較
  if (typeof computed === 'string' && typeof expectedMac === 'string') {
    if (computed.length !== expectedMac.length) {
      return false;
    }
    let result = 0;
    for (let i = 0; i < computed.length; i++) {
      result |= computed.charCodeAt(i) ^ expectedMac.charCodeAt(i);
    }
    return result === 0;
  }

  if (Buffer.isBuffer(computed) && Buffer.isBuffer(expectedMac)) {
    return computed.equals(expectedMac);
  }

  return false;
}

// ============================================================================
// 產生金鑰
// ============================================================================

/**
 * 產生隨機 HMAC 金鑰
 *
 * @param algorithm - 雜湊演算法（決定建議的金鑰長度）
 * @returns Base64 編碼的金鑰
 */
export async function generateKey(
  algorithm: HmacAlgorithm = 'sha256'
): Promise<string> {
  const webAlgorithm = getWebCryptoAlgorithm(algorithm);

  const key = await crypto.subtle.generateKey(
    { name: 'HMAC', hash: webAlgorithm },
    true,
    ['sign', 'verify']
  );

  const exported = await crypto.subtle.exportKey('raw', key);
  return Buffer.from(exported).toString('base64');
}

/**
 * 產生隨機 HMAC 金鑰（二進位）
 */
export async function generateKeyBytes(
  algorithm: HmacAlgorithm = 'sha256'
): Promise<Uint8Array> {
  const webAlgorithm = getWebCryptoAlgorithm(algorithm);

  const key = await crypto.subtle.generateKey(
    { name: 'HMAC', hash: webAlgorithm },
    true,
    ['sign', 'verify']
  );

  const exported = await crypto.subtle.exportKey('raw', key);
  return new Uint8Array(exported);
}
