# password and key block of the program

import os
from hashlib import scrypt

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

def derive_key(password: str, salt: bytes) -> bytes:
    """Password + salt -> 32 secret bytes. scrypt is deliberately slow and
    memory-hungry, which makes guessing passwords from a stolen database costly.
    We call it with two DIFFERENT salts so the results are unrelated:
    password_salt -> password_hash (login check), kek_salt -> KEK (wraps the DEK)."""
    return scrypt(password.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)

def new_dek() -> bytes:
    """A fresh random 256-bit data encryption key (DEK)."""
    return AESGCM.generate_key(bit_length=256)


def seal(key: bytes, plaintext: bytes, email: str) -> bytes:
    """AES-256-GCM encrypt. Returns nonce + ciphertext as one blob.
    The random nonce isn't secret (GCM just must never reuse one per key), so it
    is stored in front. `email` is associated data: not encrypted, but decryption
    fails if it differs, so a blob can't be swapped onto another user's row."""
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plaintext, email.encode())

def unseal(key: bytes, blob: bytes, email: str) -> bytes:
    """Reverse of seal(). Raises InvalidTag if the key, data or email is wrong."""
    return AESGCM(key).decrypt(blob[:12], blob[12:], email.encode())

def generate_keypair() -> tuple[str, bytes]:
    """RSA-2048 key pair -> (public key PEM text, private key PEM bytes)."""
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    private_pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                    serialization.NoEncryption())  # protected by seal() instead
    public_pem = key.public_key().public_bytes(serialization.Encoding.PEM,
                                               serialization.PublicFormat.SubjectPublicKeyInfo)
    return public_pem.decode(), private_pem

# OAEP padding for secure RSA
OAEP = padding.OAEP(mgf=padding.MGF1(hashes.SHA256()), algorithm=hashes.SHA256(), label=None)

def wrap_with_public_key(public_pem: str, dek: bytes) -> bytes:
    """Encrypt a DEK so only the matching private key can recover it."""
    return serialization.load_pem_public_key(public_pem.encode()).encrypt(dek, OAEP)

def unwrap_with_private_key(private_pem: bytes, wrapped_dek: bytes) -> bytes:
    """Recover a DEK using the private key."""
    return serialization.load_pem_private_key(private_pem, password=None).decrypt(wrapped_dek, OAEP)
