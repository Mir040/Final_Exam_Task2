# bob_keygen.py
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend

def generate_rsa_keys(private_path="private.pem", public_path="public.pem", bits=2048):
    # Generate private key
    private_key = rsa.generate_private_key(
        public_exponent=65537,
        key_size=bits,
        backend=default_backend()
    )

    # Serialize private key (PEM)
    priv_pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption()  # for simplicity; you may add passphrase
    )
    with open(private_path, "wb") as f:
        f.write(priv_pem)
    print(f"Saved private key to {private_path}")

    # Serialize public key (PEM)
    public_key = private_key.public_key()
    pub_pem = public_key.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo
    )
    with open(public_path, "wb") as f:
        f.write(pub_pem)
    print(f"Saved public key to {public_path}")

if __name__ == "__main__":
    generate_rsa_keys()