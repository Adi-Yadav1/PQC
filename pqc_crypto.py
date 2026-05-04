"""
pqc_crypto.py - Post-Quantum Cryptography using Lamport Signatures

Lamport signature scheme:
- Security is based purely on SHA-256 hash functions
- Resistant to quantum computer attacks (Shor's algorithm cannot break it)
- One-time signature: each keypair should only be used once

Key sizes:
  - Private key: 256 pairs of 32-byte random values (~16 KB)
  - Public key:  256 pairs of SHA-256 hashes (~16 KB)
  - Signature:   256 selected 32-byte values (~8 KB)
"""

import os
import hashlib
import json


def generate_lamport_keypair():
    """
    Generate a Lamport one-time signature keypair.

    Returns:
        private_key (list): 256 pairs of 32-byte random secrets, hex-encoded.
        public_key  (list): 256 pairs of SHA-256 hashes of private key halves.
    """
    private_key = []
    public_key = []

    for _ in range(256):
        sk0 = os.urandom(32)
        sk1 = os.urandom(32)
        pk0 = hashlib.sha256(sk0).digest()
        pk1 = hashlib.sha256(sk1).digest()
        private_key.append([sk0.hex(), sk1.hex()])
        public_key.append([pk0.hex(), pk1.hex()])

    return private_key, public_key


def sign_message(message: str, private_key: list) -> str:
    """
    Sign a message using a Lamport private key.

    Process:
      1. Compute SHA-256 hash of the message (256 bits)
      2. For each bit i: if bit==0 reveal sk[i][0], else reveal sk[i][1]
      3. Signature = concatenated revealed secrets (JSON list)

    Args:
        message (str): The message string to sign.
        private_key (list): Lamport private key.

    Returns:
        str: JSON-encoded signature (list of 256 hex strings).
    """
    msg_hash = hashlib.sha256(message.encode('utf-8')).digest()

    signature = []
    for i in range(256):
        byte_idx = i // 8
        bit_idx = 7 - (i % 8)  # MSB first
        bit = (msg_hash[byte_idx] >> bit_idx) & 1
        signature.append(private_key[i][bit])

    return json.dumps(signature)


def verify_signature(message: str, signature_json: str, public_key: list) -> bool:
    """
    Verify a Lamport signature against a message and public key.

    Process:
      1. Compute SHA-256 hash of the message
      2. For each bit i: hash signature[i] and compare with public_key[i][bit]
      3. All 256 must match for a valid signature.

    Args:
        message (str): The original message string.
        signature_json (str): JSON-encoded signature list.
        public_key (list): Lamport public key.

    Returns:
        bool: True if signature is valid.
    """
    try:
        signature = json.loads(signature_json)
        if len(signature) != 256:
            return False

        msg_hash = hashlib.sha256(message.encode('utf-8')).digest()

        for i in range(256):
            byte_idx = i // 8
            bit_idx = 7 - (i % 8)
            bit = (msg_hash[byte_idx] >> bit_idx) & 1
            revealed = bytes.fromhex(signature[i])
            hashed = hashlib.sha256(revealed).hexdigest()
            if hashed != public_key[i][bit]:
                return False

        return True
    except Exception:
        return False


def public_key_to_address(public_key: list) -> str:
    """
    Derive a wallet address from a Lamport public key.
    Address = SHA-256 of the serialized public key (64-char hex).
    """
    pk_bytes = json.dumps(public_key, sort_keys=True).encode('utf-8')
    return hashlib.sha256(pk_bytes).hexdigest()
