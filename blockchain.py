"""
blockchain.py - Blockchain implementation for the PQC Blockchain Wallet

The Blockchain class manages a linked list of Blocks. It:
  - Auto-creates a Genesis block on first run
  - Persists the chain to data/blockchain.json
  - Validates the entire chain (hashes + Lamport signatures)
  - Manages a pending transaction pool
  - Provides search functionality
"""

import json
import os
import time
from block import Block
from transaction import Transaction
from pqc_crypto import verify_signature


DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
BLOCKCHAIN_FILE = os.path.join(DATA_DIR, "blockchain.json")
PENDING_FILE = os.path.join(DATA_DIR, "pending.json")


class Blockchain:
    """
    Manages the full chain of blocks and the pending transaction pool.
    """

    def __init__(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        self.chain: list[Block] = []
        self.pending_transactions: list[dict] = []  # list of tx dicts
        self.difficulty = 3
        self._load()

    # ------------------------------------------------------------------ #
    #  Persistence                                                         #
    # ------------------------------------------------------------------ #

    def _load(self):
        """Load chain and pending transactions from disk."""
        if os.path.exists(BLOCKCHAIN_FILE):
            try:
                with open(BLOCKCHAIN_FILE, "r") as f:
                    data = json.load(f)
                self.chain = [Block.from_dict(b) for b in data.get("chain", [])]
                self.pending_transactions = data.get("pending", [])
            except (json.JSONDecodeError, KeyError):
                self.chain = []
                self.pending_transactions = []

        if not self.chain:
            self._create_genesis_block()
            self._save()

    def _save(self):
        """Persist chain and pending transactions to disk."""
        data = {
            "chain": [b.to_dict() for b in self.chain],
            "pending": self.pending_transactions
        }
        with open(BLOCKCHAIN_FILE, "w") as f:
            json.dump(data, f, indent=2)

    # ------------------------------------------------------------------ #
    #  Block Operations                                                    #
    # ------------------------------------------------------------------ #

    def _create_genesis_block(self):
        """Create block #0 (the genesis block with no transactions)."""
        genesis = Block(
            index=0,
            transactions=[],
            previous_hash="0" * 64,
            timestamp=time.time(),
            signature="GENESIS",
            public_key=[]
        )
        self.chain.append(genesis)

    def get_latest_block(self) -> Block:
        """Return the most recently added block."""
        return self.chain[-1]

    def add_block(self, miner_wallet) -> Block:
        """
        Mine a new block from pending transactions.

        Steps:
          1. Collect all pending transactions
          2. Create a Block with those transactions
          3. Sign the block hash with the miner's Lamport key
          4. Append to chain, clear pending pool, persist

        Args:
            miner_wallet: A Wallet instance used to sign the block.

        Returns:
            Block: The newly created and appended block.
        """
        if not self.pending_transactions:
            # Allow mining even with no transactions (creates empty block)
            pass

        previous_block = self.get_latest_block()
        new_block = Block(
            index=previous_block.index + 1,
            transactions=list(self.pending_transactions),
            previous_hash=previous_block.hash,
            timestamp=time.time()
        )

        # Mine the block (Proof of Work)
        new_block.mine_block(self.difficulty)

        # Sign block hash with miner's current Lamport keypair
        public_key_snapshot = miner_wallet.get_public_key()
        signature = miner_wallet.sign(new_block.hash)

        new_block.signature = signature
        new_block.public_key = public_key_snapshot

        self.chain.append(new_block)
        self.pending_transactions = []
        self._save()

        return new_block

    # ------------------------------------------------------------------ #
    #  Transaction Pool                                                    #
    # ------------------------------------------------------------------ #

    def add_pending_transaction(self, tx_dict: dict):
        """Add a transaction dict to the pending pool and persist."""
        self.pending_transactions.append(tx_dict)
        self._save()

    def get_pending_transactions(self) -> list:
        """Return all pending (unconfirmed) transactions."""
        return list(self.pending_transactions)

    # ------------------------------------------------------------------ #
    #  Validation                                                          #
    # ------------------------------------------------------------------ #

    def is_chain_valid(self) -> bool:
        """
        Validate the entire blockchain:
          - Each block's stored hash matches its recomputed hash
          - Each block's previous_hash matches the prior block's hash
          - Each block's Lamport signature is valid (skip genesis)

        Returns:
            bool: True if the chain is valid.
        """
        for i in range(1, len(self.chain)):
            current = self.chain[i]
            previous = self.chain[i - 1]

            # Verify hash integrity
            if current.hash != current.compute_hash():
                return False

            # Verify chain linkage
            if current.previous_hash != previous.hash:
                return False

            # Verify Proof of Work (Skip for legacy blocks without nonce)
            if current.nonce > 0 and not current.hash.startswith("0" * self.difficulty):
                return False

            # Verify Lamport signature (skip if no public key stored)
            if current.public_key and current.signature != "GENESIS":
                if not verify_signature(current.hash, current.signature, current.public_key):
                    return False

        return True

    # ------------------------------------------------------------------ #
    #  Query & Search                                                      #
    # ------------------------------------------------------------------ #

    def get_all_transactions(self) -> list:
        """Return all confirmed transactions across all blocks (as dicts)."""
        txns = []
        for block in self.chain:
            for tx in block.transactions:
                tx_copy = dict(tx)
                tx_copy["block_index"] = block.index
                txns.append(tx_copy)
        return txns

    def get_transactions_for_address(self, address: str) -> list:
        """Return all transactions where address is sender or recipient."""
        all_txns = self.get_all_transactions()
        return [t for t in all_txns
                if t.get("sender") == address or t.get("recipient") == address]

    def search_by_index(self, index: int):
        """Find a block by its index. Returns block dict or None."""
        for block in self.chain:
            if block.index == index:
                return block.to_dict()
        return None

    def search_by_hash(self, hash_str: str):
        """Find a block by its hash (full or partial). Returns block dict or None."""
        for block in self.chain:
            if block.hash == hash_str or block.hash.startswith(hash_str):
                return block.to_dict()
        return None

    def search_by_address(self, address: str) -> list:
        """Find all transactions involving a wallet address."""
        return self.get_transactions_for_address(address)

    def get_stats(self) -> dict:
        """Return summary statistics of the blockchain."""
        all_txns = self.get_all_transactions()
        return {
            "total_blocks": len(self.chain),
            "total_transactions": len(all_txns),
            "pending_transactions": len(self.pending_transactions),
            "is_valid": self.is_chain_valid(),
            "latest_block_index": self.get_latest_block().index,
            "latest_block_hash": self.get_latest_block().hash
        }

    def get_latest_blocks(self, n: int = 5) -> list:
        """Return the last n blocks as dicts (most recent first)."""
        return [b.to_dict() for b in reversed(self.chain[-n:])]

    def get_latest_transactions(self, n: int = 10) -> list:
        """Return the last n confirmed transactions (most recent first)."""
        all_txns = self.get_all_transactions()
        return list(reversed(all_txns[-n:]))
