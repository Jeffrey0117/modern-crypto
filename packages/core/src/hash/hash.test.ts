import { describe, it, expect } from 'vitest';
import {
  sha1,
  sha1Sync,
  sha256,
  sha256Sync,
  sha384,
  sha384Sync,
  sha512,
  sha512Sync,
  md5,
  md5Sync,
  hash,
  hashSync,
  createHash,
} from './index.js';

describe('Hash', () => {
  const testData = 'Hello, World!';

  describe('SHA-1', () => {
    // 預先計算的 SHA-1 雜湊值
    const expectedHex = '0a0a9f2a6772942557ab5355d76af442f8f65e01';

    it('should compute SHA-1 hash (async)', async () => {
      const result = await sha1(testData);
      expect(result).toBe(expectedHex);
    });

    it('should compute SHA-1 hash (sync)', () => {
      const result = sha1Sync(testData);
      expect(result).toBe(expectedHex);
    });

    it('should return base64 format', async () => {
      const result = await sha1(testData, { format: 'base64' });
      expect(typeof result).toBe('string');
      expect(result).toBe(Buffer.from(expectedHex, 'hex').toString('base64'));
    });

    it('should return buffer format', async () => {
      const result = await sha1(testData, { format: 'buffer' });
      expect(result).toBeInstanceOf(Uint8Array);
      expect(result.length).toBe(20); // SHA-1 = 160 bits = 20 bytes
    });
  });

  describe('SHA-256', () => {
    const expectedHex =
      'dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f';

    it('should compute SHA-256 hash (async)', async () => {
      const result = await sha256(testData);
      expect(result).toBe(expectedHex);
    });

    it('should compute SHA-256 hash (sync)', () => {
      const result = sha256Sync(testData);
      expect(result).toBe(expectedHex);
    });

    it('should return buffer format', async () => {
      const result = await sha256(testData, { format: 'buffer' });
      expect(result).toBeInstanceOf(Uint8Array);
      expect(result.length).toBe(32); // SHA-256 = 256 bits = 32 bytes
    });
  });

  describe('SHA-384', () => {
    it('should compute SHA-384 hash (async)', async () => {
      const result = await sha384(testData);
      expect(typeof result).toBe('string');
      expect((result as string).length).toBe(96); // 384 bits = 48 bytes = 96 hex chars
    });

    it('should compute SHA-384 hash (sync)', () => {
      const result = sha384Sync(testData);
      expect(typeof result).toBe('string');
      expect((result as string).length).toBe(96);
    });

    it('should return buffer format', async () => {
      const result = await sha384(testData, { format: 'buffer' });
      expect(result).toBeInstanceOf(Uint8Array);
      expect(result.length).toBe(48); // SHA-384 = 384 bits = 48 bytes
    });
  });

  describe('SHA-512', () => {
    it('should compute SHA-512 hash (async)', async () => {
      const result = await sha512(testData);
      expect(typeof result).toBe('string');
      expect((result as string).length).toBe(128); // 512 bits = 64 bytes = 128 hex chars
    });

    it('should compute SHA-512 hash (sync)', () => {
      const result = sha512Sync(testData);
      expect(typeof result).toBe('string');
      expect((result as string).length).toBe(128);
    });

    it('should return buffer format', async () => {
      const result = await sha512(testData, { format: 'buffer' });
      expect(result).toBeInstanceOf(Uint8Array);
      expect(result.length).toBe(64); // SHA-512 = 512 bits = 64 bytes
    });
  });

  describe('MD5', () => {
    const expectedHex = '65a8e27d8879283831b664bd8b7f0ad4';

    it('should compute MD5 hash (async)', async () => {
      const result = await md5(testData);
      expect(result).toBe(expectedHex);
    });

    it('should compute MD5 hash (sync)', () => {
      const result = md5Sync(testData);
      expect(result).toBe(expectedHex);
    });

    it('should return buffer format', async () => {
      const result = await md5(testData, { format: 'buffer' });
      expect(result).toBeInstanceOf(Uint8Array);
      expect(result.length).toBe(16); // MD5 = 128 bits = 16 bytes
    });
  });

  describe('hash (generic)', () => {
    it('should work with all algorithms', async () => {
      const algorithms = ['sha1', 'sha256', 'sha384', 'sha512', 'md5'] as const;

      for (const algo of algorithms) {
        const result = await hash(algo, testData);
        expect(typeof result).toBe('string');
        expect((result as string).length).toBeGreaterThan(0);
      }
    });
  });

  describe('hashSync (generic)', () => {
    it('should work with all algorithms', () => {
      const algorithms = ['sha1', 'sha256', 'sha384', 'sha512', 'md5'] as const;

      for (const algo of algorithms) {
        const result = hashSync(algo, testData);
        expect(typeof result).toBe('string');
        expect((result as string).length).toBeGreaterThan(0);
      }
    });
  });

  describe('createHash (streaming)', () => {
    it('should create streaming hash', () => {
      const h = createHash('sha256');
      h.update('Hello, ');
      h.update('World!');
      const result = h.digest('hex');

      expect(result).toBe(
        'dffd6021bb2bd5b0af676290809ec3a53191dd81c7f70a4b28688a362182986f'
      );
    });

    it('should work with binary data', () => {
      const h = createHash('sha256');
      h.update(Buffer.from([0x01, 0x02, 0x03]));
      const result = h.digest('hex');

      expect(typeof result).toBe('string');
      expect(result.length).toBe(64);
    });
  });

  describe('binary input', () => {
    it('should handle Uint8Array input', async () => {
      const data = new Uint8Array([72, 101, 108, 108, 111]); // "Hello"
      const result = await sha256(data);
      expect(result).toBe(sha256Sync('Hello'));
    });

    it('should handle ArrayBuffer input', async () => {
      const data = new TextEncoder().encode('Hello').buffer;
      const result = await sha256(data);
      expect(result).toBe(sha256Sync('Hello'));
    });
  });

  describe('empty input', () => {
    it('should handle empty string', async () => {
      const result = await sha256('');
      expect(result).toBe(
        'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
      );
    });
  });
});
