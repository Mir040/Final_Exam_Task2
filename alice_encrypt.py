# alice_encrypt.py
import os
import hashlib
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, serialization, hashes
from cryptography.hazmat.primitives.asymmetric import padding as asympadding
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives import constant_time
from cryptography.hazmat.primitives import keywrap  # not used; just for reference
from cryptography.hazmat.primitives import hmac
import secrets

# Filenames (deliverables)
PLAINTEXT = "alice_message.txt"
ENCRYPTED_FILE = "encrypted_file.bin"
AES_KEY_ENC = "aes_key_encrypted.bin"
IV_FILE = "iv.bin"
ORIGINAL_HASH = "original_sha256.txt"
AES_KEY_FILE = "aes_key.bin"  # optional: store raw AES key if you want (DON'T share)

def ensure_plaintext():
    if not os.path.exists(PLAINTEXT):
        sample = b"Hello Bob,\nThis is Alice's secret file. Replace this with your own message.\n"
        with open(PLAINTEXT, "wb") as f:
            f.write(sample)
        print(f"Created sample {PLAINTEXT}. Edit it if you want.")
    else:
        print(f"{PLAINTEXT} already exists; leaving as is.")

def sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(4096), b""):
            h.update(chunk)
    return h.hexdigest()

def generate_aes_key_iv():
    key = secrets.token_bytes(32)  # AES-256 key
    iv = secrets.token_bytes(16)   # 16 bytes for AES-CBC
    with open(AES_KEY_FILE, "wb") as f:
        f.write(key)   # Keep locally for testing if you want, but don't send to Bob
    with open(IV_FILE, "wb") as f:
        f.write(iv)
    print(f"Generated AES key (saved to {AES_KEY_FILE}) and IV (saved to {IV_FILE})")
    return key, iv

def aes_encrypt_file(key, iv, infile=PLAINTEXT, outfile=ENCRYPTED_FILE):
    # read plaintext
    with open(infile, "rb") as f:
        plaintext = f.read()

    # PKCS7 padding to block size 128 bits
    padder = padding.PKCS7(128).padder()
    padded_data = padder.update(plaintext) + padder.finalize()

    # AES-CBC encrypt
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()

    with open(outfile, "wb") as f:
        f.write(ciphertext)
    print(f"Encrypted {infile} -> {outfile}")

def rsa_encrypt_aes_key(pubkey_path="public.pem", key=AES_KEY_FILE, out=AES_KEY_ENC):
    # read AES key bytes
    with open(key, "rb") as f:
        key_bytes = f.read()
    # load public key
    with open(pubkey_path, "rb") as f:
        pub = serialization.load_pem_public_key(f.read(), backend=default_backend())

    # RSA-OAEP encrypt
    ciphertext = pub.encrypt(
        key_bytes,
        asympadding.OAEP(
            mgf=asympadding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None
        )
    )
    with open(out, "wb") as f:
        f.write(ciphertext)
    print(f"Encrypted AES key with RSA public key -> {out}")

if __name__ == "__main__":
    ensure_plaintext()
    # compute and save original file hash
    original_hash = sha256_of_file(PLAINTEXT)
    with open(ORIGINAL_HASH, "w") as f:
        f.write(original_hash)
    print(f"Original SHA-256 saved to {ORIGINAL_HASH}: {original_hash}")

    aes_key, aes_iv = generate_aes_key_iv()
    # we saved AES key to AES_KEY_FILE; use it to encrypt file
    aes_encrypt_file(aes_key, aes_iv)
    rsa_encrypt_aes_key(pubkey_path="public.pem", key=AES_KEY_FILE, out=AES_KEY_ENC)

    print("Done. Deliver to Bob: encrypted_file.bin, aes_key_encrypted.bin, iv.bin")