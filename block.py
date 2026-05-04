"""
block.py - Block data structure for the PQC Blockchain Wallet

Each block contains:
  - An index (position in chain)
  - Timestamp
  - A list of transactions
  - The hash of the previous block (chain linkage)
  - Its own SHA-256 hash
  - A Lamport signature from the miner
  - The miner's public key (for signature verification)
"""

import hashlib
import json
import time


class Block:
    """
    Represents a single block in the blockchain.

    Attributes:
        index (int):           Position in the chain (genesis = 0).
        timestamp (float):     Unix timestamp of block creation.
        transactions (list):   List of Transaction dicts in this block.
        previous_hash (str):   Hash of the preceding block.
        hash (str):            SHA-256 hash of this block's content.
        signature (str):       Lamport signature by the miner.
        public_key (list):     Miner's Lamport public key (for verification).
        nonce (int):           Simple nonce (reserved for PoW extension).
    """

    def __init__(self, index: int, transactions: list, previous_hash: str,
                 timestamp: float = None, signature: str = "",
                 public_key: list = None, nonce: int = 0):
        self.index = index
        self.timestamp = timestamp if timestamp is not None else time.time()
        self.transactions = transactions  # list of dicts
        self.previous_hash = previous_hash
        self.signature = signature
        self.public_key = public_key or []
        self.nonce = nonce
        # Hash is computed after all fields are set
        self.hash = self.compute_hash()

    def compute_hash(self) -> str:
        """
        Compute SHA-256 hash of the block content.
        Excludes the hash and signature fields to avoid circular dependency.
        """
        block_content = {
            "index": self.index,
            "timestamp": self.timestamp,
            "transactions": self.transactions,
            "previous_hash": self.previous_hash,
            "nonce": self.nonce
        }
        block_string = json.dumps(block_content, sort_keys=True)
        return hashlib.sha256(block_string.encode('utf-8')).hexdigest()

    def mine_block(self, difficulty: int):
        """
        Proof of Work algorithm.
        Iteratively compute the hash until it begins with '0' * difficulty.
        """
        target = "0" * difficulty
        while not self.hash.startswith(target):
            self.nonce += 1
            self.hash = self.compute_hash()

    def get_signable_string(self) -> str:
        """Return the string the miner signs (the block's hash)."""
        return self.hash

    def to_dict(self) -> dict:
        """Serialize block to a dictionary for JSON persistence."""
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "transactions": self.transactions,
            "previous_hash": self.previous_hash,
            "hash": self.hash,
            "signature": self.signature,
            "public_key": self.public_key,
            "nonce": self.nonce
        }

    @classmethod
    def from_dict(cls, data: dict) -> "Block":
        """Deserialize a block from a dictionary."""
        block = cls(
            index=data["index"],
            transactions=data["transactions"],
            previous_hash=data["previous_hash"],
            timestamp=data["timestamp"],
            signature=data.get("signature", ""),
            public_key=data.get("public_key", []),
            nonce=data.get("nonce", 0)
        )
        block.hash = data["hash"]  # Restore stored hash (don't recompute)
        return block

    def __repr__(self):
        return (f"Block(index={self.index}, "
                f"txns={len(self.transactions)}, "
                f"hash={self.hash[:16]}...)")
