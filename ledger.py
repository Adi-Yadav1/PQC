"""
ledger.py - Balance ledger for the PQC Blockchain Wallet

Tracks wallet balances in a JSON file. In a production blockchain
balances would be derived from UTXO sets; here we store them
directly for simplicity (educational demo).
"""

import json
import os


DATA_DIR = os.path.join(os.path.dirname(__file__), "data")
LEDGER_FILE = os.path.join(DATA_DIR, "ledger.json")


class Ledger:
    """
    Simple key-value ledger mapping wallet_address -> balance (PKC).

    The ledger is persisted to data/ledger.json on every mutation.
    """

    def __init__(self):
        os.makedirs(DATA_DIR, exist_ok=True)
        self._balances: dict = {}
        self._load()

    def _load(self):
        """Load balances from disk."""
        if os.path.exists(LEDGER_FILE):
            try:
                with open(LEDGER_FILE, "r") as f:
                    self._balances = json.load(f)
            except (json.JSONDecodeError, IOError):
                self._balances = {}

    def _save(self):
        """Persist balances to disk."""
        with open(LEDGER_FILE, "w") as f:
            json.dump(self._balances, f, indent=2)

    def get_balance(self, address: str) -> float:
        """
        Return the balance for a wallet address.
        Returns 0.0 if the address is not yet in the ledger.
        """
        return float(self._balances.get(address, 0.0))

    def set_balance(self, address: str, amount: float):
        """Set the exact balance for a wallet address."""
        self._balances[address] = float(amount)
        self._save()

    def credit(self, address: str, amount: float):
        """Add amount to a wallet's balance."""
        current = self.get_balance(address)
        self._balances[address] = current + float(amount)
        self._save()

    def debit(self, address: str, amount: float) -> bool:
        """
        Subtract amount from a wallet's balance.

        Returns:
            bool: True if debit succeeded (sufficient funds), False otherwise.
        """
        current = self.get_balance(address)
        if current < float(amount):
            return False
        self._balances[address] = current - float(amount)
        self._save()
        return True

    def initialize_address(self, address: str, initial_balance: float = 0.0):
        """
        Register a new wallet address in the ledger with an initial balance.
        Does NOT overwrite an existing entry.
        """
        if address not in self._balances:
            self._balances[address] = float(initial_balance)
            self._save()

    def get_all(self) -> dict:
        """Return a copy of all balances."""
        return dict(self._balances)


# Singleton ledger instance shared across the app
_ledger = None


def get_ledger() -> Ledger:
    """Return the singleton Ledger instance."""
    global _ledger
    if _ledger is None:
        _ledger = Ledger()
    return _ledger
