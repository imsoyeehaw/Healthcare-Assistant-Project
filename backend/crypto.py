import os
import base64
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def generate_user_dek() -> bytes:
    """Generates a 256-bit (32-byte) Data Encryption Key for a single tenant."""
    return AESGCM.generate_key(bit_length=256)


def encrypt_record(plaintext: str, dek: bytes) -> dict:
    """Encrypts sanitized text using AES-256-GCM with a random 12-byte nonce."""
    aesgcm = AESGCM(dek)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), None)
    return {
        "nonce_b64": base64.b64encode(nonce).decode("utf-8"),
        "ciphertext_b64": base64.b64encode(ciphertext).decode("utf-8"),
    }


def decrypt_record(nonce_b64: str, ciphertext_b64: str, dek: bytes) -> str:
    """Decrypts AES-256-GCM ciphertext using the user's DEK."""
    aesgcm = AESGCM(dek)
    nonce = base64.b64decode(nonce_b64)
    ciphertext = base64.b64decode(ciphertext_b64)
    return aesgcm.decrypt(nonce, ciphertext, None).decode("utf-8")