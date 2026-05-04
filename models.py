"""
models.py - SQLite database models for the PQC Blockchain Wallet

Tables:
  users    - id, username, password_hash, balance
  profiles - user_id, wallet_address, created_at

All database operations go through these helper functions.
"""

import sqlite3
import os

DB_DIR = os.path.join(os.path.dirname(__file__), "database")
DB_PATH = os.path.join(DB_DIR, "database.db")


def get_connection() -> sqlite3.Connection:
    """Return a new SQLite connection with row factory set."""
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    return conn


def init_db():
    """
    Create the database tables if they do not exist.
    Safe to call multiple times (uses IF NOT EXISTS).
    """
    os.makedirs(DB_DIR, exist_ok=True)
    conn = get_connection()
    try:
        cursor = conn.cursor()

        # Users table
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id            INTEGER PRIMARY KEY AUTOINCREMENT,
                username      TEXT    UNIQUE NOT NULL,
                password_hash TEXT    NOT NULL,
                balance       REAL    DEFAULT 1000.0,
                created_at    TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        """)

        # Profiles table — wallet address per user
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS profiles (
                user_id        INTEGER PRIMARY KEY,
                wallet_address TEXT,
                kyber_public_key TEXT,
                kyber_secret_key TEXT,
                created_at     TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY (user_id) REFERENCES users(id)
            )
        """)

        # Add columns to existing profiles table if they don't exist
        try:
            cursor.execute("ALTER TABLE profiles ADD COLUMN kyber_public_key TEXT")
            cursor.execute("ALTER TABLE profiles ADD COLUMN kyber_secret_key TEXT")
        except sqlite3.OperationalError:
            pass # Columns likely already exist

        conn.commit()
        print("Database initialized successfully.")
    finally:
        conn.close()


# ------------------------------------------------------------------ #
#  User Operations                                                     #
# ------------------------------------------------------------------ #

def create_user(username: str, password_hash: str) -> int:
    """
    Insert a new user. Returns the new user's ID, or -1 on conflict.
    """
    conn = get_connection()
    try:
        cursor = conn.cursor()
        cursor.execute(
            "INSERT INTO users (username, password_hash, balance) VALUES (?, ?, ?)",
            (username, password_hash, 1000.0)
        )
        conn.commit()
        return cursor.lastrowid
    except sqlite3.IntegrityError:
        return -1
    finally:
        conn.close()


def get_user_by_username(username: str) -> dict | None:
    """Return a user dict by username, or None if not found."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_user_by_id(user_id: int) -> dict | None:
    """Return a user dict by ID, or None if not found."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT * FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_all_users() -> list:
    """Return all users as a list of dicts."""
    conn = get_connection()
    try:
        rows = conn.execute("SELECT * FROM users").fetchall()
        return [dict(r) for r in rows]
    finally:
        conn.close()


# ------------------------------------------------------------------ #
#  Balance Operations                                                  #
# ------------------------------------------------------------------ #

def get_balance(user_id: int) -> float:
    """Return the balance of a user by ID."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT balance FROM users WHERE id = ?", (user_id,)
        ).fetchone()
        return float(row["balance"]) if row else 0.0
    finally:
        conn.close()


def update_balance(user_id: int, new_balance: float) -> float:
    """Set a user's balance to new_balance. Returns the updated balance."""
    conn = get_connection()
    try:
        conn.execute(
            "UPDATE users SET balance = ? WHERE id = ?",
            (float(new_balance), user_id)
        )
        conn.commit()
        return float(new_balance)
    finally:
        conn.close()


def get_balance_by_wallet(wallet_address: str) -> float:
    """
    Return the balance for a user identified by wallet address.
    Joins users and profiles tables.
    """
    conn = get_connection()
    try:
        row = conn.execute("""
            SELECT u.balance
            FROM users u
            JOIN profiles p ON u.id = p.user_id
            WHERE p.wallet_address = ?
        """, (wallet_address,)).fetchone()
        return float(row["balance"]) if row else 0.0
    finally:
        conn.close()


def credit_balance_by_wallet(wallet_address: str, amount: float) -> bool:
    """Add amount to the balance of the user with the given wallet address."""
    conn = get_connection()
    try:
        conn.execute("""
            UPDATE users SET balance = balance + ?
            WHERE id = (SELECT user_id FROM profiles WHERE wallet_address = ?)
        """, (float(amount), wallet_address))
        conn.commit()
        return conn.total_changes > 0
    finally:
        conn.close()


# ------------------------------------------------------------------ #
#  Profile Operations                                                  #
# ------------------------------------------------------------------ #

def create_profile(user_id: int, wallet_address: str, kyber_public_key: str = None, kyber_secret_key: str = None):
    """Create a profile entry linking a user to their wallet address and Kyber keys."""
    conn = get_connection()
    try:
        conn.execute(
            "INSERT OR IGNORE INTO profiles (user_id, wallet_address, kyber_public_key, kyber_secret_key) VALUES (?, ?, ?, ?)",
            (user_id, wallet_address, kyber_public_key, kyber_secret_key)
        )
        conn.commit()
    finally:
        conn.close()


def get_profile(user_id: int) -> dict | None:
    """Return the profile for a user (joined with users table)."""
    conn = get_connection()
    try:
        row = conn.execute("""
            SELECT u.id as user_id, u.username, u.balance, u.created_at,
                   p.wallet_address, p.kyber_public_key, p.kyber_secret_key, p.created_at as profile_created_at
            FROM users u
            LEFT JOIN profiles p ON u.id = p.user_id
            WHERE u.id = ?
        """, (user_id,)).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_wallet_address(user_id: int) -> str | None:
    """Return the wallet address for a user, or None if not set."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT wallet_address FROM profiles WHERE user_id = ?", (user_id,)
        ).fetchone()
        return row["wallet_address"] if row else None
    finally:
        conn.close()


def get_kyber_keys(user_id: int) -> dict | None:
    """Return the kyber public and secret keys for a user."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT kyber_public_key, kyber_secret_key FROM profiles WHERE user_id = ?", (user_id,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()


def get_kyber_keys_by_wallet(wallet_address: str) -> dict | None:
    """Return the kyber public and secret keys by wallet address."""
    conn = get_connection()
    try:
        row = conn.execute(
            "SELECT kyber_public_key, kyber_secret_key FROM profiles WHERE wallet_address = ?", (wallet_address,)
        ).fetchone()
        return dict(row) if row else None
    finally:
        conn.close()
