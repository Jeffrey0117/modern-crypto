import { describe, it, expect } from 'vitest';
import {
  generateKey,
  generateKeyBytes,
  deriveKey,
  encrypt,
  decrypt,
  encryptBytes,
  decryptBytes,
  encryptString,
  decryptString,
  encryptWithPassword,
  decryptWithPassword,
} from './index.js';

describe('AES', () => {
  const testPlaintext = 'Hello, World! 你好世界！';

  describe('generateKey', () => {
    it('should generate 256-bit key by default', async () => {
      const key = await generateKey();
      expect(typeof key).toBe('string');
      // Base64 of 32 bytes = 44 characters (with padding)
      expect(key.length).toBe(44);
    });

    it('should generate 128-bit key', async () => {
      const key = await generateKey(128);
      // Base64 of 16 bytes = 24 characters
      expect(key.length).toBe(24);
    });

    it('should generate 192-bit key', async () => {
      const key = await generateKey(192);
      // Base64 of 24 bytes = 32 characters
      expect(key.length).toBe(32);
    });

    it('should generate unique keys', async () => {
      const keys = new Set<string>();
      for (let i = 0; i < 100; i++) {
        keys.add(await generateKey());
      }
      expect(keys.size).toBe(100);
    });
  });

  describe('generateKeyBytes', () => {
    it('should generate Uint8Array key', async () => {
      const key = await generateKeyBytes();
      expect(key).toBeInstanceOf(Uint8Array);
      expect(key.length).toBe(32); // 256 bits
    });
  });

  describe('deriveKey', () => {
    it('should derive key from password', async () => {
      const key = await deriveKey('password123', 'salt1234567890ab');
      expect(typeof key).toBe('string');
      expect(key.length).toBe(44); // 256-bit key
    });

    it('should be deterministic', async () => {
      const key1 = await deriveKey('password', 'salt');
      const key2 = await deriveKey('password', 'salt');
      expect(key1).toBe(key2);
    });

    it('should produce different keys for different passwords', async () => {
      const key1 = await deriveKey('password1', 'salt');
      const key2 = await deriveKey('password2', 'salt');
      expect(key1).not.toBe(key2);
    });

    it('should produce different keys for different salts', async () => {
      const key1 = await deriveKey('password', 'salt1');
      const key2 = await deriveKey('password', 'salt2');
      expect(key1).not.toBe(key2);
    });
  });

  describe('encrypt/decrypt (GCM)', () => {
    it('should encrypt and decrypt string', async () => {
      const key = await generateKey();
      const encrypted = await encrypt(testPlaintext, key);

      expect(encrypted.ciphertext).toBeDefined();
      expect(encrypted.iv).toBeDefined();
      expect(encrypted.tag).toBeDefined();

      const decrypted = await decrypt(encrypted, key);
      expect(decrypted).toBe(testPlaintext);
    });

    it('should encrypt and decrypt Uint8Array', async () => {
      const key = await generateKey();
      const data = new TextEncoder().encode(testPlaintext);
      const encrypted = await encrypt(data, key);

      const decrypted = await decrypt(encrypted, key);
      expect(decrypted).toBe(testPlaintext);
    });

    it('should produce different ciphertext for same plaintext', async () => {
      const key = await generateKey();
      const encrypted1 = await encrypt(testPlaintext, key);
      const encrypted2 = await encrypt(testPlaintext, key);

      // Different IV should produce different ciphertext
      expect(encrypted1.ciphertext).not.toBe(encrypted2.ciphertext);
    });

    it('should fail with wrong key', async () => {
      const key1 = await generateKey();
      const key2 = await generateKey();
      const encrypted = await encrypt(testPlaintext, key1);

      await expect(decrypt(encrypted, key2)).rejects.toThrow();
    });

    it('should fail with tampered tag', async () => {
      const key = await generateKey();
      const encrypted = await encrypt(testPlaintext, key);

      // Tamper with authentication tag (GCM mode)
      // 將 tag 的第一個字元改掉，這會導致驗證失敗
      const tamperedTag = 'A' + encrypted.tag!.slice(1);
      const tampered = { ...encrypted, tag: tamperedTag };

      await expect(decrypt(tampered, key)).rejects.toThrow();
    });
  });

  describe('encrypt/decrypt (CBC)', () => {
    it('should encrypt and decrypt with CBC mode', async () => {
      const key = await generateKey();
      const encrypted = await encrypt(testPlaintext, key, { mode: 'cbc' });

      expect(encrypted.ciphertext).toBeDefined();
      expect(encrypted.iv).toBeDefined();
      expect(encrypted.tag).toBeUndefined(); // CBC doesn't have tag

      const decrypted = await decrypt(encrypted, key, { mode: 'cbc' });
      expect(decrypted).toBe(testPlaintext);
    });
  });

  describe('encrypt/decrypt (CTR)', () => {
    it('should encrypt and decrypt with CTR mode', async () => {
      const key = await generateKey();
      const encrypted = await encrypt(testPlaintext, key, { mode: 'ctr' });

      expect(encrypted.ciphertext).toBeDefined();
      expect(encrypted.iv).toBeDefined();

      const decrypted = await decrypt(encrypted, key, { mode: 'ctr' });
      expect(decrypted).toBe(testPlaintext);
    });
  });

  describe('encryptBytes/decryptBytes', () => {
    it('should return binary result', async () => {
      const key = await generateKeyBytes();
      const encrypted = await encryptBytes(testPlaintext, key);

      expect(encrypted.ciphertext).toBeInstanceOf(Uint8Array);
      expect(encrypted.iv).toBeInstanceOf(Uint8Array);
      expect(encrypted.tag).toBeInstanceOf(Uint8Array);

      const decrypted = await decryptBytes(encrypted, key);
      expect(decrypted).toBeInstanceOf(Uint8Array);
      expect(new TextDecoder().decode(decrypted)).toBe(testPlaintext);
    });
  });

  describe('encryptString/decryptString', () => {
    it('should encrypt to single string', async () => {
      const key = await generateKey();
      const encrypted = await encryptString(testPlaintext, key);

      expect(typeof encrypted).toBe('string');
      expect(encrypted.startsWith('1.')).toBe(true);

      const decrypted = await decryptString(encrypted, key);
      expect(decrypted).toBe(testPlaintext);
    });

    it('should fail with invalid format', async () => {
      const key = await generateKey();

      await expect(decryptString('invalid', key)).rejects.toThrow(
        'Invalid encrypted string format'
      );
    });
  });

  describe('encryptWithPassword/decryptWithPassword', () => {
    it('should encrypt and decrypt with password', async () => {
      const password = 'my-secret-password';
      const { encrypted, salt } = await encryptWithPassword(
        testPlaintext,
        password
      );

      expect(encrypted.ciphertext).toBeDefined();
      expect(salt).toBeDefined();

      const decrypted = await decryptWithPassword(encrypted, password, salt);
      expect(decrypted).toBe(testPlaintext);
    });

    it('should fail with wrong password', async () => {
      const { encrypted, salt } = await encryptWithPassword(
        testPlaintext,
        'correct-password'
      );

      await expect(
        decryptWithPassword(encrypted, 'wrong-password', salt)
      ).rejects.toThrow();
    });
  });

  describe('edge cases', () => {
    it('should handle empty string', async () => {
      const key = await generateKey();
      const encrypted = await encrypt('', key);
      const decrypted = await decrypt(encrypted, key);
      expect(decrypted).toBe('');
    });

    it('should handle large data', async () => {
      const key = await generateKey();
      const largeData = 'x'.repeat(100000);
      const encrypted = await encrypt(largeData, key);
      const decrypted = await decrypt(encrypted, key);
      expect(decrypted).toBe(largeData);
    });

    it('should handle unicode characters', async () => {
      const key = await generateKey();
      const unicode = '🎉 こんにちは 中文 العربية';
      const encrypted = await encrypt(unicode, key);
      const decrypted = await decrypt(encrypted, key);
      expect(decrypted).toBe(unicode);
    });
  });
});
