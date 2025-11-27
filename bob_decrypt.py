# bob_decrypt.py
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding as asympadding
from cryptography.hazmat.backends import default_backend

PRIVATE_KEY = "private.pem"
AES_KEY_ENC = "aes_key_encrypted.bin"
IV_FILE = "iv.bin"
ENCRYPTED_FILE = "encrypted_file.bin"
DECRYPTED_FILE = "decrypted_message.txt"
ORIGINAL_HASH = "original_sha256.txt"

def rsa_decrypt_aes_key(private_key_path=PRIVATE_KEY, encrypted_key_path=AES_KEY_ENC):
    with open(private_key_path, "rb") as f:
        priv = serialization.load_pem_private_key(f.read(), password=None, backend=default_backend())
    with open(encrypted_key_path, "rb") as f:
        enc = f.read()
    key = priv.decrypt(
        enc,
        asympadding.OAEP(
            mgf=asympadding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    print("RSA decrypted AES key.")
    return key

def aes_decrypt_file(key, iv, infile=ENCRYPTED_FILE, outfile=DECRYPTED_FILE):
    with open(infile, "rb") as f:
        ciphertext = f.read()

    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_plain = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded_plain) + unpadder.finalize()

    with open(outfile, "wb") as f:
        f.write(plaintext)
    print(f"Decrypted {infile} -> {outfile}")

def sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()

if __name__ == "__main__":
    # Step 1: decrypt AES key with Bob's private key
    aes_key = rsa_decrypt_aes_key()

    # Step 2: read IV
    with open(IV_FILE, "rb") as f:
        iv = f.read()
    if len(iv) != 16:
        raise ValueError("IV length is not 16 bytes")

    # Step 3: decrypt file
    aes_decrypt_file(aes_key, iv)

    # Step 4: compute SHA-256 and compare
    try:
        original_hash = open(ORIGINAL_HASH, "r").read().strip()
    except FileNotFoundError:
        original_hash = None

    decrypted_hash = sha256_of_file(DECRYPTED_FILE)
    print(f"Decrypted file SHA-256: {decrypted_hash}")
    if original_hash:
        print(f"Original SHA-256:       {original_hash}")
        if decrypted_hash == original_hash:
            print("Integrity check PASSED: decrypted file equals the original.")
        else:
            print("Integrity check FAILED: hashes differ!")
    else:
        print("Original hash file not found; cannot compare.")