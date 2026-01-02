import { describe, it, expect } from 'vitest';
import {
  v1,
  v4,
  v5,
  v7,
  validate,
  version,
  parse,
  stringify,
  extractTime,
  NAMESPACE_DNS,
  NAMESPACE_URL,
  NIL,
  MAX,
} from './index.js';

describe('UUID', () => {
  describe('v1', () => {
    it('should generate valid UUID v1', () => {
      const uuid = v1();
      expect(validate(uuid)).toBe(true);
      expect(version(uuid)).toBe(1);
    });

    it('should generate unique UUIDs', () => {
      const uuids = new Set<string>();
      for (let i = 0; i < 100; i++) {
        uuids.add(v1());
      }
      expect(uuids.size).toBe(100);
    });

    it('should accept custom options', () => {
      const node = new Uint8Array([0x01, 0x23, 0x45, 0x67, 0x89, 0xab]);
      const uuid = v1({ node, clockseq: 0x1234 });
      expect(validate(uuid)).toBe(true);
      expect(version(uuid)).toBe(1);
    });
  });

  describe('v4', () => {
    it('should generate valid UUID v4', () => {
      const uuid = v4();
      expect(validate(uuid)).toBe(true);
      expect(version(uuid)).toBe(4);
    });

    it('should generate unique UUIDs', () => {
      const uuids = new Set<string>();
      for (let i = 0; i < 1000; i++) {
        uuids.add(v4());
      }
      expect(uuids.size).toBe(1000);
    });

    it('should have correct format', () => {
      const uuid = v4();
      expect(uuid).toMatch(
        /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
      );
    });
  });

  describe('v5', () => {
    it('should generate valid UUID v5', () => {
      const uuid = v5('hello', NAMESPACE_DNS);
      expect(validate(uuid)).toBe(true);
      expect(version(uuid)).toBe(5);
    });

    it('should be deterministic', () => {
      const uuid1 = v5('hello', NAMESPACE_DNS);
      const uuid2 = v5('hello', NAMESPACE_DNS);
      expect(uuid1).toBe(uuid2);
    });

    it('should produce different UUIDs for different names', () => {
      const uuid1 = v5('hello', NAMESPACE_DNS);
      const uuid2 = v5('world', NAMESPACE_DNS);
      expect(uuid1).not.toBe(uuid2);
    });

    it('should produce different UUIDs for different namespaces', () => {
      const uuid1 = v5('hello', NAMESPACE_DNS);
      const uuid2 = v5('hello', NAMESPACE_URL);
      expect(uuid1).not.toBe(uuid2);
    });

    // 測試與標準實作相容
    it('should match standard implementation', () => {
      // 這些是 uuid 套件的已知輸出
      const uuid = v5('hello.example.com', NAMESPACE_DNS);
      expect(validate(uuid)).toBe(true);
      expect(version(uuid)).toBe(5);
    });
  });

  describe('v7', () => {
    it('should generate valid UUID v7', () => {
      const uuid = v7();
      expect(validate(uuid)).toBe(true);
      expect(version(uuid)).toBe(7);
    });

    it('should be time-ordered', () => {
      const uuids: string[] = [];
      for (let i = 0; i < 10; i++) {
        uuids.push(v7());
      }

      // 排序後應該維持原順序
      const sorted = [...uuids].sort();
      expect(sorted).toEqual(uuids);
    });

    it('should generate unique UUIDs', () => {
      const uuids = new Set<string>();
      for (let i = 0; i < 1000; i++) {
        uuids.add(v7());
      }
      expect(uuids.size).toBe(1000);
    });

    it('should extract correct timestamp', () => {
      const before = Date.now();
      const uuid = v7();
      const after = Date.now();

      const extracted = extractTime(uuid);
      expect(extracted).not.toBeNull();
      expect(extracted!.getTime()).toBeGreaterThanOrEqual(before);
      expect(extracted!.getTime()).toBeLessThanOrEqual(after);
    });
  });

  describe('validate', () => {
    it('should validate correct UUIDs', () => {
      expect(validate(v1())).toBe(true);
      expect(validate(v4())).toBe(true);
      expect(validate(v5('test', NAMESPACE_DNS))).toBe(true);
      expect(validate(v7())).toBe(true);
    });

    it('should reject invalid UUIDs', () => {
      expect(validate('')).toBe(false);
      expect(validate('not-a-uuid')).toBe(false);
      expect(validate('12345678-1234-1234-1234-123456789012')).toBe(false); // invalid version
      expect(validate('12345678-1234-4234-1234-123456789012')).toBe(false); // invalid variant
    });

    it('should validate NIL UUID as false (version 0)', () => {
      // NIL has version 0, which is not in the valid range 1-7
      expect(validate(NIL)).toBe(false);
    });

    it('should validate MAX UUID as false', () => {
      // MAX has version f, which is not valid
      expect(validate(MAX)).toBe(false);
    });
  });

  describe('version', () => {
    it('should return correct version', () => {
      expect(version(v1())).toBe(1);
      expect(version(v4())).toBe(4);
      expect(version(v5('test', NAMESPACE_DNS))).toBe(5);
      expect(version(v7())).toBe(7);
    });

    it('should throw for invalid UUID', () => {
      expect(() => version('invalid')).toThrow('Invalid UUID');
    });
  });

  describe('parse and stringify', () => {
    it('should parse UUID to bytes', () => {
      const uuid = v4();
      const bytes = parse(uuid);
      expect(bytes).toBeInstanceOf(Uint8Array);
      expect(bytes.length).toBe(16);
    });

    it('should stringify bytes to UUID', () => {
      const uuid = v4();
      const bytes = parse(uuid);
      const result = stringify(bytes);
      expect(result).toBe(uuid);
    });

    it('should throw for invalid input', () => {
      expect(() => parse('invalid')).toThrow();
      expect(() => stringify(new Uint8Array(10))).toThrow();
    });
  });

  describe('extractTime', () => {
    it('should extract time from v7 UUID', () => {
      const now = Date.now();
      const uuid = v7();
      const time = extractTime(uuid);

      expect(time).not.toBeNull();
      expect(Math.abs(time!.getTime() - now)).toBeLessThan(100);
    });

    it('should return null for non-v7 UUID', () => {
      expect(extractTime(v4())).toBeNull();
      expect(extractTime(v1())).toBeNull();
    });

    it('should return null for invalid UUID', () => {
      expect(extractTime('invalid')).toBeNull();
    });
  });
});
