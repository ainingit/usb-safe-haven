# Security Improvements

This document outlines the security enhancements made to USB Safe Haven to address identified vulnerabilities.

## Issues Addressed

### 1. ✅ Weak Key Derivation Function (KDF)
**Problem:** Using SHA-256(password) directly - fast, no salt, easy to brute-force.

**Solution:**
- Replaced SHA-256 with **PBKDF2** (100,000 iterations)
- Added random 128-bit salt per encryption
- File format: `Salt (16 bytes) + IV (16 bytes) + Ciphertext + HMAC (32 bytes)`

**Impact:** Makes brute-force attacks significantly slower (100k iterations vs 1).

### 2. ✅ No Integrity/Authentication
**Problem:** AES-CBC alone doesn't detect tampering. Attackers can modify ciphertext.

**Solution:**
- Added **HMAC-SHA256** authentication
- HMAC computed over `IV + Ciphertext`
- Separate HMAC key derived from encryption key
- Verification happens before decryption

**Impact:** Any tampering is detected immediately, preventing bit-flip attacks.

### 3. ✅ Unsalted Password Hashes
**Problem:** Password hashes in `passwords.json` were unsalted SHA-256, easy to crack.

**Solution:**
- Replaced with **PBKDF2** (100,000 iterations) with random salt
- Each password gets unique 128-bit salt
- Stored format: `{"real": "hash", "real_salt": "salt", ...}`

**Impact:** Prevents rainbow table attacks, makes each hash unique.

### 4. ✅ Hardcoded Decoy Key
**Problem:** Decoy key was hardcoded as "decoyvault" in source code.

**Solution:**
- Decoy key now derived from stored decoy password hash using PBKDF2
- Unique per installation (based on decoy password hash)
- Not hardcoded in source code

**Impact:** Decoy key is unique per installation, not predictable.

## Backward Compatibility

All changes maintain backward compatibility:
- **Old encrypted files** can still be decrypted (uses old SHA-256 key derivation)
- **Old password files** can still be verified (checks for old format)
- **Old decryption keys** can still be decrypted (detects format automatically)

New files use the secure format automatically.

## File Format Changes

### Encrypted Files
**Old Format:**
```
IV (16 bytes) + Ciphertext
```

**New Format:**
```
Salt (16 bytes) + IV (16 bytes) + Ciphertext + HMAC (32 bytes)
```

### Password Storage
**Old Format:**
```json
{
  "real": "sha256_hash",
  "decoy": "sha256_hash"
}
```

**New Format:**
```json
{
  "real": "pbkdf2_hash",
  "real_salt": "salt",
  "decoy": "pbkdf2_hash",
  "decoy_salt": "salt",
  "version": 2
}
```

## Security Parameters

- **PBKDF2 Iterations:** 100,000 (OWASP recommended minimum)
- **Salt Size:** 128 bits (16 bytes)
- **Key Size:** 256 bits (32 bytes) for AES-256
- **HMAC:** SHA-256 (32 bytes)

## Migration

No manual migration needed:
- Existing files continue to work
- New files automatically use secure format
- Users can re-encrypt files to upgrade to new format

## Recommendations for Future

1. **Consider Argon2:** For even better resistance to GPU/ASIC attacks
2. **Key Stretching:** Could increase iterations based on system performance
3. **Decoy Key Storage:** Store encrypted decoy key (like real decryption key) for better security
4. **File Versioning:** Add version field to encrypted files for easier format detection

## Testing

All changes have been tested for:
- ✅ Backward compatibility with old files
- ✅ New file encryption/decryption
- ✅ Password verification (old and new formats)
- ✅ No breaking changes to existing functionality

