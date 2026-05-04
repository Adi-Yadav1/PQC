"""
transaction.py - Transaction data structure for the PQC Blockchain Wallet

Each transaction represents a transfer of PKC tokens from one wallet
address to another, signed with a Lamport signature.
"""

import time
import hashlib
import json


class Transaction:
    """
    Represents a single blockchain transaction.

    Attributes:
        sender (str):      Wallet address of the sender.
        recipient (str):   Wallet address of the recipient.
        amount (float):    Amount of PKC to transfer.
        timestamp (float): Unix timestamp when transaction was created.
        signature (str):   Lamport signature of the transaction payload.
    """

    def __init__(self, sender: str, recipient: str, amount: float,
                 timestamp: float = None, signature: str = "", encrypted_payload: dict = None):
        self.sender = sender
        self.recipient = recipient
        self.amount = float(amount)
        self.timestamp = timestamp if timestamp is not None else time.time()
        self.signature = signature
        self.encrypted_payload = encrypted_payload

    def get_signable_string(self) -> str:
        """Return the canonical string used for signing (excludes signature)."""
        base_str = f"{self.sender}:{self.recipient}:{self.amount:.8f}:{self.timestamp:.6f}"
        if self.encrypted_payload:
            payload_str = json.dumps(self.encrypted_payload, sort_keys=True)
            return f"{base_str}:{payload_str}"
        return base_str

    def get_transaction_id(self) -> str:
        """Compute a unique transaction ID as SHA-256 of the signable string."""
        return hashlib.sha256(self.get_signable_string().encode()).hexdigest()

    def to_dict(self) -> dict:
        """Serialize transaction to a dict for JSON storage."""
        return {
            "sender": self.sender,
            "recipient": self.recipient,
            "amount": self.amount,
            "timestamp": self.timestamp,
            "signature": self.signature,
            "encrypted_payload": self.encrypted_payload,
            "tx_id": self.get_transaction_id()
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Transaction":
        """Deserialize a transaction from a dictionary."""
        return cls(
            sender=data["sender"],
            recipient=data["recipient"],
            amount=data["amount"],
            timestamp=data.get("timestamp", time.time()),
            signature=data.get("signature", ""),
            encrypted_payload=data.get("encrypted_payload")
        )

    def __repr__(self):
        return (f"Transaction({self.sender[:10]}... → {self.recipient[:10]}..., "
                f"{self.amount} PKC)")
