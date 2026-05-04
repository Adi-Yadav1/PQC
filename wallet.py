"""
wallet.py - Wallet management for the PQC Blockchain Wallet

A Wallet holds a Lamport keypair and derives a wallet address from it.
Because Lamport is a ONE-TIME signature scheme, the wallet tracks
how many times it has been used and auto-rotates keys after each use.
"""

import json
import hashlib
from pqc_crypto import generate_lamport_keypair, sign_message, public_key_to_address


class Wallet:
    """
    Manages a Lamport keypair and wallet address.

    The Lamport scheme is one-time, so a new keypair is generated
    after each signing operation. The wallet address remains stable
    (it is stored in the database profile, not derived live from keys).

    Usage:
        wallet = Wallet()
        address = wallet.get_address()
        signature = wallet.sign("some message")
    """

    def __init__(self):
        """Create a new wallet by generating a fresh Lamport keypair."""
        self._private_key, self._public_key = generate_lamport_keypair()
        self._address = public_key_to_address(self._public_key)
        self._use_count = 0

    def get_address(self) -> str:
        """Return the wallet's public address (SHA-256 of public key)."""
        return self._address

    def get_public_key(self) -> list:
        """Return the current Lamport public key."""
        return self._public_key

    def sign(self, message: str) -> str:
        """
        Sign a message with the current Lamport private key.
        Automatically rotates to a new keypair after signing
        (because Lamport keys are one-time use).

        Args:
            message (str): The message to sign.

        Returns:
            str: JSON-encoded Lamport signature.
        """
        signature = sign_message(message, self._private_key)
        self._use_count += 1
        # Rotate keys after use (Lamport one-time property)
        self._rotate_keys()
        return signature

    def _rotate_keys(self):
        """Generate a fresh keypair after key usage (one-time signature)."""
        # Note: address stays the same (it was stored in DB profile already)
        self._private_key, self._public_key = generate_lamport_keypair()

    def to_dict(self) -> dict:
        """Export wallet state (public info only — never export private key)."""
        return {
            "address": self._address,
            "public_key": self._public_key,
            "use_count": self._use_count
        }

    def __repr__(self):
        return f"Wallet(address={self._address[:16]}..., uses={self._use_count})"


# Global server wallet used for mining blocks
# (In a real system, each user would have their own wallet stored client-side)
_server_wallet = None


def get_server_wallet() -> Wallet:
    """
    Return the singleton server-side miner wallet.
    Created once and reused for all mining operations.
    """
    global _server_wallet
    if _server_wallet is None:
        _server_wallet = Wallet()
    return _server_wallet


def create_user_wallet() -> dict:
    """
    Create a brand-new wallet for a user and return public info.
    The wallet address will be stored in the database.

    Returns:
        dict: { address, public_key }
    """
    w = Wallet()
    return {
        "address": w.get_address(),
        "public_key": w.get_public_key()
    }
