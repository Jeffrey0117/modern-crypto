# @modern-crypto/core

Modern cryptographic utilities using Web Crypto API - UUID, hashing, encryption.

## Features

- **UUID**: v1, v4, v5, v7 generation and validation
- **Hash**: SHA-1, SHA-256, SHA-384, SHA-512, MD5
- **AES**: GCM, CBC, CTR mode encryption/decryption
- **HMAC**: Message authentication with SHA family

## Requirements

- Node.js >= 18.0.0

## Installation

```bash
npm install @modern-crypto/core
```

## Usage

### UUID Generation

```typescript
import { uuidv4, uuidv7, uuidValidate, uuidVersion } from '@modern-crypto/core';

// Random UUID (most common)
const id = uuidv4();
console.log(id); // e.g., '550e8400-e29b-41d4-a716-446655440000'

// Time-sortable UUID (recommended for databases)
const timeId = uuidv7();
console.log(timeId); // e.g., '0190a5e4-4a00-7000-8000-000000000000'

// Validate UUID
console.log(uuidValidate(id)); // true
console.log(uuidVersion(id)); // 4

// Name-based UUID (deterministic)
import { uuidv5, NAMESPACE_DNS } from '@modern-crypto/core';
const nsId = uuidv5('example.com', NAMESPACE_DNS);
```

### Hashing

```typescript
import { sha256, sha256Sync, md5, createHash } from '@modern-crypto/core';

// Async (Web Crypto API)
const hash = await sha256('Hello, World!');
console.log(hash); // hex string

// Sync (Node.js crypto)
const hashSync = sha256Sync('Hello, World!');

// Different output formats
const base64 = await sha256('data', { format: 'base64' });
const buffer = await sha256('data', { format: 'buffer' });

// Streaming hash
const h = createHash('sha256');
h.update('Hello');
h.update(' World');
const result = h.digest('hex');
```

### AES Encryption

```typescript
import {
  generateAesKey,
  encrypt,
  decrypt,
  encryptString,
  decryptString,
  encryptWithPassword,
  decryptWithPassword,
} from '@modern-crypto/core';

// Generate a random key
const key = await generateAesKey(); // Base64 string

// Encrypt and decrypt
const encrypted = await encrypt('secret message', key);
console.log(encrypted); // { ciphertext, iv, tag }

const plaintext = await decrypt(encrypted, key);
console.log(plaintext); // 'secret message'

// One-liner encryption (outputs single string)
const packed = await encryptString('secret', key);
const unpacked = await decryptString(packed, key);

// Password-based encryption
const { encrypted: enc, salt } = await encryptWithPassword('secret', 'my-password');
const dec = await decryptWithPassword(enc, 'my-password', salt);
```

### HMAC

```typescript
import { hmacSha256, hmacVerify, generateHmacKey } from '@modern-crypto/core';

// Generate HMAC key
const key = await generateHmacKey();

// Calculate HMAC
const mac = await hmacSha256(key, 'message');

// Verify HMAC (constant-time comparison)
const isValid = await hmacVerify('sha256', key, 'message', mac);
```

## Subpath Exports

```typescript
import { v4 } from '@modern-crypto/core/uuid';
import { sha256 } from '@modern-crypto/core/hash';
import { encrypt } from '@modern-crypto/core/aes';
import { hmac } from '@modern-crypto/core/hmac';
```

## API Reference

### UUID

| Function | Description |
|----------|-------------|
| `uuidv1(options?)` | Time-based UUID |
| `uuidv4()` | Random UUID |
| `uuidv5(name, namespace)` | Name-based UUID (SHA-1) |
| `uuidv7()` | Unix time-sortable UUID |
| `uuidValidate(uuid)` | Validate UUID format |
| `uuidVersion(uuid)` | Get UUID version |
| `uuidParse(uuid)` | Parse to bytes |
| `uuidStringify(bytes)` | Bytes to string |
| `uuidExtractTime(uuid)` | Extract time from v7 |

### Hash

| Function | Description |
|----------|-------------|
| `sha256(data, options?)` | SHA-256 hash (async) |
| `sha256Sync(data, options?)` | SHA-256 hash (sync) |
| `sha512(data, options?)` | SHA-512 hash |
| `md5(data, options?)` | MD5 hash |
| `hash(algorithm, data, options?)` | Generic hash |
| `createHash(algorithm)` | Streaming hash |

### AES

| Function | Description |
|----------|-------------|
| `generateAesKey(length?)` | Generate random key |
| `deriveKey(password, salt, iterations?, length?)` | PBKDF2 key derivation |
| `encrypt(plaintext, key, options?)` | AES encryption |
| `decrypt(encrypted, key, options?)` | AES decryption |
| `encryptString(plaintext, key)` | Encrypt to single string |
| `decryptString(encrypted, key)` | Decrypt from string |
| `encryptWithPassword(plaintext, password)` | Password encryption |
| `decryptWithPassword(encrypted, password, salt)` | Password decryption |

### HMAC

| Function | Description |
|----------|-------------|
| `hmac(algorithm, key, data, options?)` | Calculate HMAC |
| `hmacSha256(key, data, options?)` | HMAC-SHA256 |
| `hmacVerify(algorithm, key, data, expected)` | Verify HMAC |
| `generateHmacKey(algorithm?)` | Generate HMAC key |

## Comparison with Original Packages

| Feature | uuid | crypto-js | @modern-crypto/core |
|---------|------|-----------|---------------------|
| Dependencies | 0 | 0 | 0 |
| TypeScript | Yes | No | Yes (native) |
| Web Crypto API | No | No | Yes |
| Tree-shakeable | Yes | No | Yes |
| UUID v7 | Yes | N/A | Yes |
| AES-GCM | N/A | Yes | Yes |

## Security Notes

- MD5 and SHA-1 are deprecated for security-sensitive applications
- AES-GCM is recommended for authenticated encryption
- PBKDF2 iterations should be at least 100,000 for passwords
- Empty HMAC keys are not supported (Web Crypto limitation)

## License

MIT
