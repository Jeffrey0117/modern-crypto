/**
 * UUID 模組 - 使用 Web Crypto API 實作 UUID v1/v4/v5/v7
 *
 * UUID 版本說明：
 * - v1: 基於時間戳和 MAC 地址（這裡用隨機 node ID）
 * - v4: 完全隨機
 * - v5: 基於命名空間和名稱的 SHA-1 雜湊
 * - v7: 基於 Unix 時間戳的排序友好 UUID (RFC 9562)
 */

import { createHash } from 'node:crypto';

// ============================================================================
// 常數定義
// ============================================================================

/** 預定義的命名空間 UUID */
export const NAMESPACE_DNS = '6ba7b810-9dad-11d1-80b4-00c04fd430c8';
export const NAMESPACE_URL = '6ba7b811-9dad-11d1-80b4-00c04fd430c8';
export const NAMESPACE_OID = '6ba7b812-9dad-11d1-80b4-00c04fd430c8';
export const NAMESPACE_X500 = '6ba7b814-9dad-11d1-80b4-00c04fd430c8';

/** 空 UUID */
export const NIL = '00000000-0000-0000-0000-000000000000';

/** 最大 UUID */
export const MAX = 'ffffffff-ffff-ffff-ffff-ffffffffffff';

// ============================================================================
// 工具函數
// ============================================================================

/** 十六進位查詢表 */
const HEX: string[] = [];
for (let i = 0; i < 256; i++) {
  HEX[i] = (i + 0x100).toString(16).slice(1);
}

/**
 * 將位元組陣列轉換為 UUID 字串格式
 * 格式: xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx
 */
function bytesToUuid(bytes: Uint8Array): string {
  return (
    HEX[bytes[0]] +
    HEX[bytes[1]] +
    HEX[bytes[2]] +
    HEX[bytes[3]] +
    '-' +
    HEX[bytes[4]] +
    HEX[bytes[5]] +
    '-' +
    HEX[bytes[6]] +
    HEX[bytes[7]] +
    '-' +
    HEX[bytes[8]] +
    HEX[bytes[9]] +
    '-' +
    HEX[bytes[10]] +
    HEX[bytes[11]] +
    HEX[bytes[12]] +
    HEX[bytes[13]] +
    HEX[bytes[14]] +
    HEX[bytes[15]]
  );
}

/**
 * 將 UUID 字串解析為位元組陣列
 */
function uuidToBytes(uuid: string): Uint8Array {
  const bytes = new Uint8Array(16);
  const hex = uuid.replace(/-/g, '');

  if (hex.length !== 32) {
    throw new TypeError('Invalid UUID');
  }

  for (let i = 0; i < 16; i++) {
    bytes[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }

  return bytes;
}

/**
 * 產生密碼學安全的隨機位元組
 */
function getRandomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
}

// ============================================================================
// UUID v1 - 時間戳 + 節點 ID
// ============================================================================

// v1 狀態（保持單調性）
let _lastMSecs = 0;
let _lastNSecs = 0;
let _clockseq = 0;
let _node: Uint8Array | null = null;

export interface V1Options {
  node?: Uint8Array;
  clockseq?: number;
  msecs?: number;
  nsecs?: number;
}

/**
 * 產生 UUID v1
 *
 * UUID v1 基於時間戳和節點 ID（通常是 MAC 地址）
 * 格式: time_low-time_mid-time_hi_and_version-clock_seq_hi-node
 */
export function v1(options?: V1Options): string {
  const opts = options ?? {};

  // 取得節點 ID（優先使用選項，否則用隨機值）
  let node = opts.node ?? _node;
  if (!node) {
    node = getRandomBytes(6);
    // 設定多播位元，表示這是隨機生成的
    node[0] |= 0x01;
    _node = node;
  }

  // 取得 clock sequence
  let clockseq = opts.clockseq ?? _clockseq;
  if (opts.clockseq === undefined && _clockseq === 0) {
    clockseq = (getRandomBytes(2)[0] << 8) | getRandomBytes(2)[1];
    clockseq &= 0x3fff; // 14 位元
    _clockseq = clockseq;
  }

  // 取得時間戳
  let msecs = opts.msecs ?? Date.now();
  let nsecs = opts.nsecs ?? _lastNSecs + 1;

  // 處理時鐘回撥
  const dt = msecs - _lastMSecs + (nsecs - _lastNSecs) / 10000;

  if (dt < 0 && opts.clockseq === undefined) {
    clockseq = (clockseq + 1) & 0x3fff;
  }

  if ((dt < 0 || msecs > _lastMSecs) && opts.nsecs === undefined) {
    nsecs = 0;
  }

  if (nsecs >= 10000) {
    throw new Error('UUID v1: Can\'t create more than 10M uuids/sec');
  }

  _lastMSecs = msecs;
  _lastNSecs = nsecs;
  _clockseq = clockseq;

  // UUID 時間戳是從 1582-10-15 開始的 100ns 間隔數
  // JavaScript 時間戳是從 1970-01-01 開始的毫秒數
  // 差距: 12219292800000 毫秒
  msecs += 12219292800000;

  // 計算 100ns 間隔
  const tl = ((msecs & 0xfffffff) * 10000 + nsecs) % 0x100000000;
  const tmh = ((msecs / 0x100000000) * 10000) & 0xfffffff;

  const bytes = new Uint8Array(16);

  // time_low (32 bits)
  bytes[0] = (tl >>> 24) & 0xff;
  bytes[1] = (tl >>> 16) & 0xff;
  bytes[2] = (tl >>> 8) & 0xff;
  bytes[3] = tl & 0xff;

  // time_mid (16 bits)
  bytes[4] = (tmh >>> 8) & 0xff;
  bytes[5] = tmh & 0xff;

  // time_hi_and_version (16 bits) - 版本 1
  bytes[6] = ((tmh >>> 24) & 0x0f) | 0x10;
  bytes[7] = (tmh >>> 16) & 0xff;

  // clock_seq_hi_and_reserved (8 bits) - variant RFC 4122
  bytes[8] = (clockseq >>> 8) | 0x80;

  // clock_seq_low (8 bits)
  bytes[9] = clockseq & 0xff;

  // node (48 bits)
  bytes[10] = node[0];
  bytes[11] = node[1];
  bytes[12] = node[2];
  bytes[13] = node[3];
  bytes[14] = node[4];
  bytes[15] = node[5];

  return bytesToUuid(bytes);
}

// ============================================================================
// UUID v4 - 完全隨機
// ============================================================================

/**
 * 產生 UUID v4
 *
 * UUID v4 是完全隨機的，只有版本和 variant 位元是固定的
 * 這是最常用的 UUID 版本
 */
export function v4(): string {
  const bytes = getRandomBytes(16);

  // 設定版本 4
  bytes[6] = (bytes[6] & 0x0f) | 0x40;

  // 設定 variant RFC 4122
  bytes[8] = (bytes[8] & 0x3f) | 0x80;

  return bytesToUuid(bytes);
}

// ============================================================================
// UUID v5 - 命名空間 + SHA-1
// ============================================================================

/**
 * 產生 UUID v5
 *
 * UUID v5 基於命名空間 UUID 和名稱的 SHA-1 雜湊
 * 相同的命名空間和名稱永遠產生相同的 UUID
 *
 * @param name - 要雜湊的名稱
 * @param namespace - 命名空間 UUID（可以使用預定義的 NAMESPACE_* 常數）
 */
export function v5(name: string, namespace: string): string {
  // 將命名空間 UUID 轉換為位元組
  const namespaceBytes = uuidToBytes(namespace);

  // 將名稱轉換為位元組
  const nameBytes = new TextEncoder().encode(name);

  // 合併命名空間和名稱
  const data = new Uint8Array(namespaceBytes.length + nameBytes.length);
  data.set(namespaceBytes);
  data.set(nameBytes, namespaceBytes.length);

  // 計算 SHA-1 雜湊
  const hash = createHash('sha1').update(data).digest();

  // 取前 16 位元組
  const bytes = new Uint8Array(hash.buffer, hash.byteOffset, 16);

  // 設定版本 5
  bytes[6] = (bytes[6] & 0x0f) | 0x50;

  // 設定 variant RFC 4122
  bytes[8] = (bytes[8] & 0x3f) | 0x80;

  return bytesToUuid(bytes);
}

// ============================================================================
// UUID v7 - Unix 時間戳 (RFC 9562)
// ============================================================================

// v7 狀態（保持單調性）
let _v7LastTime = 0;
let _v7LastRandom = new Uint8Array(10);

/**
 * 產生 UUID v7
 *
 * UUID v7 是 RFC 9562 定義的新版本，基於 Unix 毫秒時間戳
 * 格式: unix_ts_ms (48 bits) | ver (4 bits) | rand_a (12 bits) | var (2 bits) | rand_b (62 bits)
 *
 * 優點：
 * - 時間排序友好，適合資料庫主鍵
 * - 包含時間資訊，可提取建立時間
 * - 高效能，適合分散式系統
 */
export function v7(): string {
  const now = Date.now();
  const bytes = new Uint8Array(16);

  if (now === _v7LastTime) {
    // 同一毫秒內，遞增隨機部分
    let i = 9;
    while (i >= 0 && _v7LastRandom[i] === 0xff) {
      _v7LastRandom[i] = 0;
      i--;
    }
    if (i >= 0) {
      _v7LastRandom[i]++;
    }
  } else {
    // 新的毫秒，產生新的隨機部分
    _v7LastTime = now;
    crypto.getRandomValues(_v7LastRandom);
  }

  // Unix 時間戳 (48 bits, big-endian)
  bytes[0] = (now / 0x10000000000) & 0xff;
  bytes[1] = (now / 0x100000000) & 0xff;
  bytes[2] = (now / 0x1000000) & 0xff;
  bytes[3] = (now / 0x10000) & 0xff;
  bytes[4] = (now / 0x100) & 0xff;
  bytes[5] = now & 0xff;

  // 版本 7 (4 bits) + rand_a (12 bits)
  bytes[6] = 0x70 | (_v7LastRandom[0] & 0x0f);
  bytes[7] = _v7LastRandom[1];

  // variant (2 bits) + rand_b (62 bits)
  bytes[8] = 0x80 | (_v7LastRandom[2] & 0x3f);
  bytes[9] = _v7LastRandom[3];
  bytes[10] = _v7LastRandom[4];
  bytes[11] = _v7LastRandom[5];
  bytes[12] = _v7LastRandom[6];
  bytes[13] = _v7LastRandom[7];
  bytes[14] = _v7LastRandom[8];
  bytes[15] = _v7LastRandom[9];

  return bytesToUuid(bytes);
}

// ============================================================================
// 工具函數
// ============================================================================

/**
 * 驗證 UUID 格式
 */
export function validate(uuid: string): boolean {
  const regex =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[1-7][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  return regex.test(uuid);
}

/**
 * 取得 UUID 版本
 */
export function version(uuid: string): number {
  if (!validate(uuid)) {
    throw new TypeError('Invalid UUID');
  }
  return parseInt(uuid.charAt(14), 16);
}

/**
 * 解析 UUID 為物件
 */
export function parse(uuid: string): Uint8Array {
  if (!validate(uuid)) {
    throw new TypeError('Invalid UUID');
  }
  return uuidToBytes(uuid);
}

/**
 * 將位元組陣列轉換為 UUID 字串
 */
export function stringify(bytes: Uint8Array): string {
  if (bytes.length !== 16) {
    throw new TypeError('Invalid UUID bytes');
  }
  return bytesToUuid(bytes);
}

/**
 * 從 UUID v7 提取時間戳
 */
export function extractTime(uuid: string): Date | null {
  if (!validate(uuid)) {
    return null;
  }

  const ver = version(uuid);
  if (ver !== 7) {
    return null;
  }

  const bytes = uuidToBytes(uuid);

  // 提取 48 位元時間戳
  const ms =
    bytes[0] * 0x10000000000 +
    bytes[1] * 0x100000000 +
    bytes[2] * 0x1000000 +
    bytes[3] * 0x10000 +
    bytes[4] * 0x100 +
    bytes[5];

  return new Date(ms);
}
