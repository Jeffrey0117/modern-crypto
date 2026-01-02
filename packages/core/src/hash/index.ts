/**
 * Hash 模組 - 使用 Web Crypto API 實作雜湊函數
 *
 * 支援的演算法：
 * - SHA-1 (不建議用於安全用途)
 * - SHA-256
 * - SHA-384
 * - SHA-512
 * - MD5 (使用 Node.js crypto，不建議用於安全用途)
 */

import { createHash as nodeCreateHash, type BinaryLike } from 'node:crypto';

// ============================================================================
// 型別定義
// ============================================================================

/** 支援的雜湊演算法 */
export type HashAlgorithm = 'sha1' | 'sha256' | 'sha384' | 'sha512' | 'md5';

/** 輸出格式 */
export type OutputFormat = 'hex' | 'base64' | 'buffer';

export interface HashOptions {
  /** 輸出格式，預設 'hex' */
  format?: OutputFormat;
}

// ============================================================================
// Web Crypto API 雜湊
// ============================================================================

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
 * 使用 Web Crypto API 計算雜湊（SHA 系列）
 */
async function webCryptoHash(
  algorithm: 'SHA-1' | 'SHA-256' | 'SHA-384' | 'SHA-512',
  data: Uint8Array
): Promise<ArrayBuffer> {
  return crypto.subtle.digest(algorithm, toArrayBuffer(data));
}

/** 二進位資料輸入型別 */
export type BinaryInput = string | Uint8Array | ArrayBuffer;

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
    case 'base64': {
      // Node.js 環境
      return Buffer.from(bytes).toString('base64');
    }
    case 'buffer':
      return bytes;
    default:
      throw new Error(`Unknown format: ${format}`);
  }
}

// ============================================================================
// SHA-1
// ============================================================================

/**
 * 計算 SHA-1 雜湊
 *
 * ⚠️ 警告：SHA-1 已被認為不安全，請勿用於密碼或安全敏感的應用
 *
 * @param data - 要雜湊的資料
 * @param options - 選項
 * @returns 雜湊值
 */
export async function sha1(
  data: BinaryInput,
  options?: HashOptions
): Promise<string | Uint8Array> {
  const format = options?.format ?? 'hex';
  const bytes = toUint8Array(data);
  const hash = await webCryptoHash('SHA-1', bytes);
  return formatOutput(hash, format);
}

/**
 * 同步計算 SHA-1 雜湊
 */
export function sha1Sync(
  data: string | BinaryLike,
  options?: HashOptions
): string | Buffer {
  const format = options?.format ?? 'hex';
  const hash = nodeCreateHash('sha1').update(data).digest();

  switch (format) {
    case 'hex':
      return hash.toString('hex');
    case 'base64':
      return hash.toString('base64');
    case 'buffer':
      return hash;
    default:
      throw new Error(`Unknown format: ${format}`);
  }
}

// ============================================================================
// SHA-256
// ============================================================================

/**
 * 計算 SHA-256 雜湊
 *
 * SHA-256 是目前最常用的雜湊演算法，適合大多數用途
 *
 * @param data - 要雜湊的資料
 * @param options - 選項
 * @returns 雜湊值
 */
export async function sha256(
  data: BinaryInput,
  options?: HashOptions
): Promise<string | Uint8Array> {
  const format = options?.format ?? 'hex';
  const bytes = toUint8Array(data);
  const hash = await webCryptoHash('SHA-256', bytes);
  return formatOutput(hash, format);
}

/**
 * 同步計算 SHA-256 雜湊
 */
export function sha256Sync(
  data: string | BinaryLike,
  options?: HashOptions
): string | Buffer {
  const format = options?.format ?? 'hex';
  const hash = nodeCreateHash('sha256').update(data).digest();

  switch (format) {
    case 'hex':
      return hash.toString('hex');
    case 'base64':
      return hash.toString('base64');
    case 'buffer':
      return hash;
    default:
      throw new Error(`Unknown format: ${format}`);
  }
}

// ============================================================================
// SHA-384
// ============================================================================

/**
 * 計算 SHA-384 雜湊
 */
export async function sha384(
  data: BinaryInput,
  options?: HashOptions
): Promise<string | Uint8Array> {
  const format = options?.format ?? 'hex';
  const bytes = toUint8Array(data);
  const hash = await webCryptoHash('SHA-384', bytes);
  return formatOutput(hash, format);
}

/**
 * 同步計算 SHA-384 雜湊
 */
export function sha384Sync(
  data: string | BinaryLike,
  options?: HashOptions
): string | Buffer {
  const format = options?.format ?? 'hex';
  const hash = nodeCreateHash('sha384').update(data).digest();

  switch (format) {
    case 'hex':
      return hash.toString('hex');
    case 'base64':
      return hash.toString('base64');
    case 'buffer':
      return hash;
    default:
      throw new Error(`Unknown format: ${format}`);
  }
}

// ============================================================================
// SHA-512
// ============================================================================

/**
 * 計算 SHA-512 雜湊
 *
 * SHA-512 提供更高的安全性，但計算速度較慢
 */
export async function sha512(
  data: BinaryInput,
  options?: HashOptions
): Promise<string | Uint8Array> {
  const format = options?.format ?? 'hex';
  const bytes = toUint8Array(data);
  const hash = await webCryptoHash('SHA-512', bytes);
  return formatOutput(hash, format);
}

/**
 * 同步計算 SHA-512 雜湊
 */
export function sha512Sync(
  data: string | BinaryLike,
  options?: HashOptions
): string | Buffer {
  const format = options?.format ?? 'hex';
  const hash = nodeCreateHash('sha512').update(data).digest();

  switch (format) {
    case 'hex':
      return hash.toString('hex');
    case 'base64':
      return hash.toString('base64');
    case 'buffer':
      return hash;
    default:
      throw new Error(`Unknown format: ${format}`);
  }
}

// ============================================================================
// MD5
// ============================================================================

/**
 * 計算 MD5 雜湊
 *
 * ⚠️ 警告：MD5 已被認為不安全，請勿用於密碼或安全敏感的應用
 * 僅用於相容性或非安全用途（如檔案校驗）
 *
 * 注意：Web Crypto API 不支援 MD5，所以使用 Node.js crypto
 */
export async function md5(
  data: BinaryInput,
  options?: HashOptions
): Promise<string | Uint8Array> {
  const format = options?.format ?? 'hex';
  const bytes = toUint8Array(data);
  const hash = nodeCreateHash('md5').update(bytes).digest();

  switch (format) {
    case 'hex':
      return hash.toString('hex');
    case 'base64':
      return hash.toString('base64');
    case 'buffer':
      return new Uint8Array(hash);
    default:
      throw new Error(`Unknown format: ${format}`);
  }
}

/**
 * 同步計算 MD5 雜湊
 */
export function md5Sync(
  data: string | BinaryLike,
  options?: HashOptions
): string | Buffer {
  const format = options?.format ?? 'hex';
  const hash = nodeCreateHash('md5').update(data).digest();

  switch (format) {
    case 'hex':
      return hash.toString('hex');
    case 'base64':
      return hash.toString('base64');
    case 'buffer':
      return hash;
    default:
      throw new Error(`Unknown format: ${format}`);
  }
}

// ============================================================================
// 通用雜湊函數
// ============================================================================

/**
 * 計算指定演算法的雜湊
 *
 * @param algorithm - 雜湊演算法
 * @param data - 要雜湊的資料
 * @param options - 選項
 * @returns 雜湊值
 */
export async function hash(
  algorithm: HashAlgorithm,
  data: BinaryInput,
  options?: HashOptions
): Promise<string | Uint8Array> {
  switch (algorithm) {
    case 'sha1':
      return sha1(data, options);
    case 'sha256':
      return sha256(data, options);
    case 'sha384':
      return sha384(data, options);
    case 'sha512':
      return sha512(data, options);
    case 'md5':
      return md5(data, options);
    default:
      throw new Error(`Unknown algorithm: ${algorithm}`);
  }
}

/**
 * 同步計算指定演算法的雜湊
 */
export function hashSync(
  algorithm: HashAlgorithm,
  data: string | BinaryLike,
  options?: HashOptions
): string | Buffer {
  switch (algorithm) {
    case 'sha1':
      return sha1Sync(data, options);
    case 'sha256':
      return sha256Sync(data, options);
    case 'sha384':
      return sha384Sync(data, options);
    case 'sha512':
      return sha512Sync(data, options);
    case 'md5':
      return md5Sync(data, options);
    default:
      throw new Error(`Unknown algorithm: ${algorithm}`);
  }
}

// ============================================================================
// 串流雜湊（使用 Node.js crypto）
// ============================================================================

import { createHash as createNodeHash, type Hash } from 'node:crypto';

/**
 * 建立雜湊串流
 *
 * 適用於大型檔案或串流資料
 *
 * @example
 * ```typescript
 * const hash = createHash('sha256');
 * hash.update('Hello');
 * hash.update(' World');
 * const result = hash.digest('hex');
 * ```
 */
export function createHash(algorithm: HashAlgorithm): Hash {
  return createNodeHash(algorithm);
}
