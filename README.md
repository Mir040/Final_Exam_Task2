# Hybrid Encryption Demo (AES + RSA)

## Purpose
Demonstrates a hybrid encryption protocol: symmetric encryption (AES-256) for bulk data and asymmetric encryption (RSA-OAEP) to securely share the symmetric key.

## Files produced
- `alice_message.txt` — original plaintext
- `encrypted_file.bin` — file encrypted using AES-256-CBC
- `aes_key_encrypted.bin` — AES key encrypted with Bob's RSA public key (OAEP-SHA256)
- `iv.bin` — AES IV used for encryption
- `public.pem`, `private.pem` — Bob's RSA key pair (PEM)
- `decrypted_message.txt` — file produced by Bob after decryption
- `original_sha256.txt` — SHA-256 of `alice_message.txt` computed by Alice

## Flow (short)
1. Bob generates RSA key pair (`public.pem`, `private.pem`).
2. Alice generates a random AES-256 key and IV.
3. Alice encrypts `alice_message.txt` with AES-256-CBC using PKCS#7 padding → `encrypted_file.bin`.
4. Alice encrypts the AES key with Bob's RSA public key (OAEP + SHA-256) → `aes_key_encrypted.bin`.
5. Alice sends `encrypted_file.bin`, `aes_key_encrypted.bin`, and `iv.bin` (and original hash if desired) to Bob.
6. Bob decrypts AES key with his RSA private key.
7. Bob decrypts `encrypted_file.bin` with AES key + IV to recover `decrypted_message.txt`.
8. Bob computes SHA-256 of `decrypted_message.txt` and compares to the original SHA-256 to verify integrity.

## AES vs RSA — speed, use-case, security (short)
- **Speed**: AES is orders of magnitude faster than RSA for encrypting large data. RSA is slow and expensive for large messages.
- **Use-case**:
  - AES: bulk data encryption (files, streams).
  - RSA: secure key exchange, digital signatures, small messages.
- **Security**:
  - AES-256 is considered secure when used with proper IVs, padding, and key management.
  - RSA security depends on key size and chosen padding. Use OAEP for encryption and at least 2048-bit keys (4096-bit for long-term high security).
- **Hybrid advantage**: use AES for speed and RSA to securely transmit the AES key — combines strengths of both.

## Notes and best practices
- Never transmit or store raw AES keys unencrypted.
- Use authenticated encryption in production to provide confidentiality + integrity without separate HMAC.
- Protect the RSA private key with a passphrase and limit access.
- Use secure random sources for keys/IVs.