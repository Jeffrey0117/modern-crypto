/**
 * AES 加密模組 - 使用 Web Crypto API
 *
 * 支援的模式：
 * - AES-GCM (推薦，提供驗證)
 * - AES-CBC (相容性)
 * - AES-CTR (串流)
 *
 * 金鑰長度：128, 192, 256 位元
 */

// ============================================================================
// 型別定義
// ============================================================================

/** AES 模式 */
export type AesMode = 'gcm' | 'cbc' | 'ctr';

/** 金鑰長度（位元） */
export type AesKeyLength = 128 | 192 | 256;

/** 加密結果 */
export interface EncryptResult {
  /** 密文（Base64 編碼） */
  ciphertext: string;
  /** 初始化向量（Base64 編碼） */
  iv: string;
  /** 驗證標籤（僅 GCM 模式，Base64 編碼） */
  tag?: string;
}

/** 加密結果（二進位） */
export interface EncryptResultBinary {
  /** 密文 */
  ciphertext: Uint8Array;
  /** 初始化向量 */
  iv: Uint8Array;
  /** 驗證標籤（僅 GCM 模式） */
  tag?: Uint8Array;
}

/** 加密選項 */
export interface EncryptOptions {
  /** AES 模式，預設 'gcm' */
  mode?: AesMode;
  /** 自訂 IV（不建議，通常應該自動產生） */
  iv?: Uint8Array;
  /** 額外驗證資料（僅 GCM 模式） */
  additionalData?: Uint8Array;
}

/** 解密選項 */
export interface DecryptOptions {
  /** AES 模式，預設 'gcm' */
  mode?: AesMode;
  /** 額外驗證資料（僅 GCM 模式） */
  additionalData?: Uint8Array;
}

// ============================================================================
// 工具函數
// ============================================================================

/**
 * 將字串轉換為 Uint8Array
 */
function stringToBytes(str: string): Uint8Array {
  return new TextEncoder().encode(str);
}

/**
 * 將 Uint8Array 轉換為字串
 */
function bytesToString(bytes: Uint8Array): string {
  return new TextDecoder().decode(bytes);
}

/**
 * 將 Uint8Array 轉換為 Base64
 */
function bytesToBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString('base64');
}

/**
 * 將 Base64 轉換為 Uint8Array
 */
function base64ToBytes(base64: string): Uint8Array {
  return new Uint8Array(Buffer.from(base64, 'base64'));
}

/**
 * 產生隨機位元組
 */
function randomBytes(length: number): Uint8Array {
  const bytes = new Uint8Array(length);
  crypto.getRandomValues(bytes);
  return bytes;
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
 * 取得 IV 長度
 */
function getIvLength(mode: AesMode): number {
  switch (mode) {
    case 'gcm':
      return 12; // 96 bits
    case 'cbc':
      return 16; // 128 bits
    case 'ctr':
      return 16; // 128 bits
    default:
      throw new Error(`Unknown mode: ${mode}`);
  }
}

/**
 * 取得 Web Crypto 演算法名稱
 */
function getAlgorithmName(mode: AesMode): string {
  switch (mode) {
    case 'gcm':
      return 'AES-GCM';
    case 'cbc':
      return 'AES-CBC';
    case 'ctr':
      return 'AES-CTR';
    default:
      throw new Error(`Unknown mode: ${mode}`);
  }
}

// ============================================================================
// 金鑰管理
// ============================================================================

/**
 * 產生隨機 AES 金鑰
 *
 * @param length - 金鑰長度（位元），預設 256
 * @returns Base64 編碼的金鑰
 */
export async function generateKey(length: AesKeyLength = 256): Promise<string> {
  const key = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length },
    true,
    ['encrypt', 'decrypt']
  );
  const exported = await crypto.subtle.exportKey('raw', key);
  return bytesToBase64(new Uint8Array(exported));
}

/**
 * 產生隨機 AES 金鑰（二進位）
 */
export async function generateKeyBytes(
  length: AesKeyLength = 256
): Promise<Uint8Array> {
  const key = await crypto.subtle.generateKey(
    { name: 'AES-GCM', length },
    true,
    ['encrypt', 'decrypt']
  );
  const exported = await crypto.subtle.exportKey('raw', key);
  return new Uint8Array(exported);
}

/**
 * 從密碼衍生金鑰 (PBKDF2)
 *
 * @param password - 密碼
 * @param salt - 鹽值（至少 16 位元組）
 * @param iterations - 迭代次數，預設 100000
 * @param length - 金鑰長度（位元），預設 256
 * @returns Base64 編碼的金鑰
 */
export async function deriveKey(
  password: string,
  salt: string | Uint8Array,
  iterations = 100000,
  length: AesKeyLength = 256
): Promise<string> {
  const passwordBytes = stringToBytes(password);
  const saltBytes = typeof salt === 'string' ? stringToBytes(salt) : salt;

  const baseKey = await crypto.subtle.importKey(
    'raw',
    toArrayBuffer(passwordBytes),
    'PBKDF2',
    false,
    ['deriveKey']
  );

  const derivedKey = await crypto.subtle.deriveKey(
    {
      name: 'PBKDF2',
      salt: toArrayBuffer(saltBytes),
      iterations,
      hash: 'SHA-256',
    },
    baseKey,
    { name: 'AES-GCM', length },
    true,
    ['encrypt', 'decrypt']
  );

  const exported = await crypto.subtle.exportKey('raw', derivedKey);
  return bytesToBase64(new Uint8Array(exported));
}

/**
 * 匯入 AES 金鑰
 */
async function importKey(
  key: string | Uint8Array,
  mode: AesMode
): Promise<CryptoKey> {
  const keyBytes = typeof key === 'string' ? base64ToBytes(key) : key;
  const algorithmName = getAlgorithmName(mode);

  return crypto.subtle.importKey(
    'raw',
    toArrayBuffer(keyBytes),
    algorithmName,
    false,
    ['encrypt', 'decrypt']
  );
}

// ============================================================================
// 加密
// ============================================================================

/**
 * AES 加密
 *
 * @param plaintext - 明文
 * @param key - AES 金鑰（Base64 編碼或 Uint8Array）
 * @param options - 加密選項
 * @returns 加密結果
 *
 * @example
 * ```typescript
 * const key = await generateKey();
 * const result = await encrypt('Hello World', key);
 * console.log(result.ciphertext, result.iv);
 * ```
 */
export async function encrypt(
  plaintext: string | Uint8Array,
  key: string | Uint8Array,
  options?: EncryptOptions
): Promise<EncryptResult> {
  const mode = options?.mode ?? 'gcm';
  const iv = options?.iv ?? randomBytes(getIvLength(mode));
  const additionalData = options?.additionalData;

  const plaintextBytes =
    typeof plaintext === 'string' ? stringToBytes(plaintext) : plaintext;
  const cryptoKey = await importKey(key, mode);

  let algorithm: AesGcmParams | AesCbcParams | AesCtrParams;
  switch (mode) {
    case 'gcm':
      algorithm = {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: additionalData ? toArrayBuffer(additionalData) : undefined,
        tagLength: 128,
      };
      break;
    case 'cbc':
      algorithm = { name: 'AES-CBC', iv: toArrayBuffer(iv) };
      break;
    case 'ctr':
      algorithm = {
        name: 'AES-CTR',
        counter: toArrayBuffer(iv),
        length: 64,
      };
      break;
    default:
      throw new Error(`Unknown mode: ${mode}`);
  }

  const ciphertextBuffer = await crypto.subtle.encrypt(
    algorithm,
    cryptoKey,
    toArrayBuffer(plaintextBytes)
  );

  const ciphertextBytes = new Uint8Array(ciphertextBuffer);

  // GCM 模式：標籤附加在密文末尾（最後 16 位元組）
  if (mode === 'gcm') {
    const tagLength = 16;
    const actualCiphertext = ciphertextBytes.slice(0, -tagLength);
    const tag = ciphertextBytes.slice(-tagLength);

    return {
      ciphertext: bytesToBase64(actualCiphertext),
      iv: bytesToBase64(iv),
      tag: bytesToBase64(tag),
    };
  }

  return {
    ciphertext: bytesToBase64(ciphertextBytes),
    iv: bytesToBase64(iv),
  };
}

/**
 * AES 加密（二進位）
 */
export async function encryptBytes(
  plaintext: string | Uint8Array,
  key: string | Uint8Array,
  options?: EncryptOptions
): Promise<EncryptResultBinary> {
  const mode = options?.mode ?? 'gcm';
  const iv = options?.iv ?? randomBytes(getIvLength(mode));
  const additionalData = options?.additionalData;

  const plaintextBytes =
    typeof plaintext === 'string' ? stringToBytes(plaintext) : plaintext;
  const cryptoKey = await importKey(key, mode);

  let algorithm: AesGcmParams | AesCbcParams | AesCtrParams;
  switch (mode) {
    case 'gcm':
      algorithm = {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: additionalData ? toArrayBuffer(additionalData) : undefined,
        tagLength: 128,
      };
      break;
    case 'cbc':
      algorithm = { name: 'AES-CBC', iv: toArrayBuffer(iv) };
      break;
    case 'ctr':
      algorithm = {
        name: 'AES-CTR',
        counter: toArrayBuffer(iv),
        length: 64,
      };
      break;
    default:
      throw new Error(`Unknown mode: ${mode}`);
  }

  const ciphertextBuffer = await crypto.subtle.encrypt(
    algorithm,
    cryptoKey,
    toArrayBuffer(plaintextBytes)
  );

  const ciphertextBytes = new Uint8Array(ciphertextBuffer);

  if (mode === 'gcm') {
    const tagLength = 16;
    const actualCiphertext = ciphertextBytes.slice(0, -tagLength);
    const tag = ciphertextBytes.slice(-tagLength);

    return {
      ciphertext: actualCiphertext,
      iv,
      tag,
    };
  }

  return {
    ciphertext: ciphertextBytes,
    iv,
  };
}

// ============================================================================
// 解密
// ============================================================================

/**
 * AES 解密
 *
 * @param encrypted - 加密結果
 * @param key - AES 金鑰
 * @param options - 解密選項
 * @returns 明文字串
 *
 * @example
 * ```typescript
 * const plaintext = await decrypt(encryptedResult, key);
 * console.log(plaintext); // 'Hello World'
 * ```
 */
export async function decrypt(
  encrypted: EncryptResult | EncryptResultBinary,
  key: string | Uint8Array,
  options?: DecryptOptions
): Promise<string> {
  const bytes = await decryptBytes(encrypted, key, options);
  return bytesToString(bytes);
}

/**
 * AES 解密（二進位）
 */
export async function decryptBytes(
  encrypted: EncryptResult | EncryptResultBinary,
  key: string | Uint8Array,
  options?: DecryptOptions
): Promise<Uint8Array> {
  const mode = options?.mode ?? 'gcm';
  const additionalData = options?.additionalData;

  // 轉換輸入
  let ciphertext: Uint8Array;
  let iv: Uint8Array;
  let tag: Uint8Array | undefined;

  if (typeof encrypted.ciphertext === 'string') {
    // Base64 編碼的輸入
    ciphertext = base64ToBytes(encrypted.ciphertext);
    iv = base64ToBytes(encrypted.iv as string);
    tag = encrypted.tag ? base64ToBytes(encrypted.tag as string) : undefined;
  } else {
    // 二進位輸入
    ciphertext = encrypted.ciphertext;
    iv = encrypted.iv as Uint8Array;
    tag = (encrypted as EncryptResultBinary).tag;
  }

  const cryptoKey = await importKey(key, mode);

  // GCM 模式：需要將標籤附加到密文末尾
  let dataToDecrypt = ciphertext;
  if (mode === 'gcm' && tag) {
    dataToDecrypt = new Uint8Array(ciphertext.length + tag.length);
    dataToDecrypt.set(ciphertext);
    dataToDecrypt.set(tag, ciphertext.length);
  }

  let algorithm: AesGcmParams | AesCbcParams | AesCtrParams;
  switch (mode) {
    case 'gcm':
      algorithm = {
        name: 'AES-GCM',
        iv: toArrayBuffer(iv),
        additionalData: additionalData ? toArrayBuffer(additionalData) : undefined,
        tagLength: 128,
      };
      break;
    case 'cbc':
      algorithm = { name: 'AES-CBC', iv: toArrayBuffer(iv) };
      break;
    case 'ctr':
      algorithm = {
        name: 'AES-CTR',
        counter: toArrayBuffer(iv),
        length: 64,
      };
      break;
    default:
      throw new Error(`Unknown mode: ${mode}`);
  }

  const plaintextBuffer = await crypto.subtle.decrypt(
    algorithm,
    cryptoKey,
    toArrayBuffer(dataToDecrypt)
  );

  return new Uint8Array(plaintextBuffer);
}

// ============================================================================
// 便捷函數
// ============================================================================

/**
 * 使用密碼加密字串
 *
 * 自動處理金鑰衍生、鹽值產生
 *
 * @param plaintext - 明文
 * @param password - 密碼
 * @returns 加密結果（包含鹽值）
 */
export async function encryptWithPassword(
  plaintext: string,
  password: string
): Promise<{ encrypted: EncryptResult; salt: string }> {
  const salt = randomBytes(16);
  const key = await deriveKey(password, salt);
  const encrypted = await encrypt(plaintext, key);

  return {
    encrypted,
    salt: bytesToBase64(salt),
  };
}

/**
 * 使用密碼解密字串
 */
export async function decryptWithPassword(
  encrypted: EncryptResult,
  password: string,
  salt: string
): Promise<string> {
  const key = await deriveKey(password, base64ToBytes(salt));
  return decrypt(encrypted, key);
}

/**
 * 快速加密（一行程式碼加密）
 *
 * 將所有資訊打包成單一字串，方便儲存
 *
 * @returns Base64 編碼的加密資料（格式: version.iv.tag.ciphertext）
 */
export async function encryptString(
  plaintext: string,
  key: string | Uint8Array
): Promise<string> {
  const result = await encrypt(plaintext, key);
  const tag = result.tag ?? '';
  return `1.${result.iv}.${tag}.${result.ciphertext}`;
}

/**
 * 快速解密
 *
 * @param encrypted - encryptString 的輸出
 */
export async function decryptString(
  encrypted: string,
  key: string | Uint8Array
): Promise<string> {
  const parts = encrypted.split('.');
  if (parts.length !== 4 || parts[0] !== '1') {
    throw new Error('Invalid encrypted string format');
  }

  const [, iv, tag, ciphertext] = parts;

  return decrypt(
    {
      ciphertext,
      iv,
      tag: tag || undefined,
    },
    key
  );
}
