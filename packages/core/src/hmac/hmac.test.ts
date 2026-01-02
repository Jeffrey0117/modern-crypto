import { describe, it, expect } from 'vitest';
import {
  hmac,
  hmacSync,
  hmacSha256,
  hmacSha256Sync,
  hmacSha512,
  hmacSha512Sync,
  verify,
  verifySync,
  generateKey,
  generateKeyBytes,
} from './index.js';

describe('HMAC', () => {
  const testKey = 'secret-key';
  const testData = 'Hello, World!';

  describe('hmac', () => {
    it('should compute HMAC-SHA256 (async)', async () => {
      const result = await hmac('sha256', testKey, testData);
      expect(typeof result).toBe('string');
      expect((result as string).length).toBe(64); // 256 bits = 64 hex chars
    });

    it('should compute HMAC-SHA256 (sync)', () => {
      const result = hmacSync('sha256', testKey, testData);
      expect(typeof result).toBe('string');
      expect((result as string).length).toBe(64);
    });

    it('should match async and sync results', async () => {
      const asyncResult = await hmac('sha256', testKey, testData);
      const syncResult = hmacSync('sha256', testKey, testData);
      expect(asyncResult).toBe(syncResult);
    });

    it('should support all algorithms', async () => {
      const algorithms = ['sha1', 'sha256', 'sha384', 'sha512'] as const;

      for (const algo of algorithms) {
        const result = await hmac(algo, testKey, testData);
        expect(typeof result).toBe('string');
      }
    });

    it('should return different results for different keys', async () => {
      const result1 = await hmac('sha256', 'key1', testData);
      const result2 = await hmac('sha256', 'key2', testData);
      expect(result1).not.toBe(result2);
    });

    it('should return different results for different data', async () => {
      const result1 = await hmac('sha256', testKey, 'data1');
      const result2 = await hmac('sha256', testKey, 'data2');
      expect(result1).not.toBe(result2);
    });
  });

  describe('hmacSha256', () => {
    it('should compute HMAC-SHA256', async () => {
      const result = await hmacSha256(testKey, testData);
      const expected = await hmac('sha256', testKey, testData);
      expect(result).toBe(expected);
    });

    it('should compute HMAC-SHA256 (sync)', () => {
      const result = hmacSha256Sync(testKey, testData);
      const expected = hmacSync('sha256', testKey, testData);
      expect(result).toBe(expected);
    });
  });

  describe('hmacSha512', () => {
    it('should compute HMAC-SHA512', async () => {
      const result = await hmacSha512(testKey, testData);
      expect((result as string).length).toBe(128); // 512 bits = 128 hex chars
    });

    it('should compute HMAC-SHA512 (sync)', () => {
      const result = hmacSha512Sync(testKey, testData);
      expect((result as string).length).toBe(128);
    });
  });

  describe('verify', () => {
    it('should verify valid HMAC (async)', async () => {
      const mac = await hmac('sha256', testKey, testData);
      const isValid = await verify('sha256', testKey, testData, mac as string);
      expect(isValid).toBe(true);
    });

    it('should verify valid HMAC (sync)', () => {
      const mac = hmacSync('sha256', testKey, testData);
      const isValid = verifySync('sha256', testKey, testData, mac as string);
      expect(isValid).toBe(true);
    });

    it('should reject invalid HMAC', async () => {
      const isValid = await verify(
        'sha256',
        testKey,
        testData,
        'invalid-mac-value-that-is-64-chars-long-xxxxxxxxxxxxxxxxxxxxxxxx'
      );
      expect(isValid).toBe(false);
    });

    it('should reject tampered data', async () => {
      const mac = await hmac('sha256', testKey, testData);
      const isValid = await verify(
        'sha256',
        testKey,
        'tampered data',
        mac as string
      );
      expect(isValid).toBe(false);
    });

    it('should reject wrong key', async () => {
      const mac = await hmac('sha256', testKey, testData);
      const isValid = await verify('sha256', 'wrong-key', testData, mac as string);
      expect(isValid).toBe(false);
    });
  });

  describe('generateKey', () => {
    it('should generate HMAC key', async () => {
      const key = await generateKey('sha256');
      expect(typeof key).toBe('string');
      expect(key.length).toBeGreaterThan(0);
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
      const key = await generateKeyBytes('sha256');
      expect(key).toBeInstanceOf(Uint8Array);
      expect(key.length).toBeGreaterThan(0);
    });
  });

  describe('binary input', () => {
    it('should handle Uint8Array key', async () => {
      const key = new Uint8Array([1, 2, 3, 4, 5]);
      const result = await hmac('sha256', key, testData);
      expect(typeof result).toBe('string');
    });

    it('should handle Uint8Array data', async () => {
      const data = new Uint8Array([1, 2, 3, 4, 5]);
      const result = await hmac('sha256', testKey, data);
      expect(typeof result).toBe('string');
    });
  });

  describe('output formats', () => {
    it('should return hex format by default', async () => {
      const result = await hmac('sha256', testKey, testData);
      expect(typeof result).toBe('string');
      expect(result).toMatch(/^[0-9a-f]+$/);
    });

    it('should return base64 format', async () => {
      const result = await hmac('sha256', testKey, testData, { format: 'base64' });
      expect(typeof result).toBe('string');
      // Base64 characters
      expect(result).toMatch(/^[A-Za-z0-9+/=]+$/);
    });

    it('should return buffer format', async () => {
      const result = await hmac('sha256', testKey, testData, { format: 'buffer' });
      expect(result).toBeInstanceOf(Uint8Array);
      expect(result.length).toBe(32); // SHA-256 = 32 bytes
    });
  });

  describe('edge cases', () => {
    it('should handle empty data', async () => {
      const result = await hmac('sha256', testKey, '');
      expect(typeof result).toBe('string');
      expect((result as string).length).toBe(64);
    });

    it('should reject empty key (Web Crypto limitation)', async () => {
      // Web Crypto API 不支援空金鑰
      await expect(hmac('sha256', '', testData)).rejects.toThrow();
    });

    it('should handle unicode', async () => {
      const result = await hmac('sha256', '密鑰', '資料');
      expect(typeof result).toBe('string');
      expect((result as string).length).toBe(64);
    });
  });
});
