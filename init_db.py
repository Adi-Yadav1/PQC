"""
init_db.py - Database initialization script for PQC Blockchain Wallet

Run this once before starting the server:
    python init_db.py

Creates the SQLite database with users and profiles tables.
"""

import sys
import os

# Add the project directory to path
sys.path.insert(0, os.path.dirname(__file__))

from models import init_db

if __name__ == "__main__":
    print("Initializing PQC Blockchain Wallet database...")
    init_db()
    print("[OK] Database ready at database/database.db")
    print("\nNext steps:")
    print("  1. python init_balances.py   (optional: set 1000 PKC for existing users)")
    print("  2. python server.py          (start the Flask API server)")
