"""
init_balances.py - Seed 1000 PKC for all registered users

Run this after init_db.py to give every existing user a starting balance:
    python init_balances.py
"""

import sys
import os
sys.path.insert(0, os.path.dirname(__file__))

from models import get_all_users, update_balance


def init_balances(amount: float = 1000.0):
    users = get_all_users()
    if not users:
        print("No users found. Register users first, then run this script.")
        return

    print(f"Found {len(users)} user(s)")
    print("-" * 50)
    for user in users:
        update_balance(user["id"], amount)
        print(f"[OK] {user['username']:<20} -> Balance: {amount:.0f} PKC")
    print("-" * 50)
    print(f"[DONE] All {len(users)} users now have {amount:.0f} PKC balance!")


if __name__ == "__main__":
    init_balances()
