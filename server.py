"""
server.py - Flask REST API for the PQC Blockchain Wallet

Endpoints:
  POST /register             - Register a new user
  POST /login                - Login and receive a session token
  GET  /profile/<user_id>    - Get user profile + balance
  GET  /balance/<user_id>    - Get user balance only
  GET  /chain                - Get full blockchain
  GET  /verify               - Verify blockchain validity
  POST /send_transaction     - Create & sign a transaction
  POST /mine                 - Mine a new block
  GET  /transactions         - Get all transactions (optionally filtered)
  GET  /block/<index>        - Get a single block by index
  GET  /search               - Search blockchain
  GET  /pending              - Get pending transactions
"""

import os
import sys
import uuid
import datetime

from flask import Flask, request, jsonify
from flask_cors import CORS
from werkzeug.security import generate_password_hash, check_password_hash

# Add backend dir to path
sys.path.insert(0, os.path.dirname(__file__))

from models import (
    init_db, create_user, get_user_by_username, get_user_by_id,
    create_profile, get_profile, get_wallet_address,
    get_balance, update_balance, credit_balance_by_wallet,
    get_kyber_keys, get_kyber_keys_by_wallet
)
from blockchain import Blockchain
from wallet import get_server_wallet, create_user_wallet
from transaction import Transaction
from analysis import get_chain_stats, validate_chain_report, get_block_summary
from kyber_kem import kyber_keygen, kyber_encrypt_payload, kyber_decrypt_payload

# ------------------------------------------------------------------ #
#  App Setup                                                           #
# ------------------------------------------------------------------ #

app = Flask(__name__)
CORS(app, origins=["http://localhost:5173", "http://localhost:3000", "http://127.0.0.1:5173"])

# Initialize DB and blockchain on startup
init_db()
blockchain = Blockchain()
miner_wallet = get_server_wallet()

# In-memory token store: { token_str: user_id }
# (Simple auth for demo; replace with JWT in production)
active_tokens: dict[str, int] = {}


# ------------------------------------------------------------------ #
#  Auth Helpers                                                        #
# ------------------------------------------------------------------ #

def generate_token(user_id: int) -> str:
    """Generate a simple UUID token and store it."""
    token = str(uuid.uuid4())
    active_tokens[token] = user_id
    return token


def get_user_from_token(token: str) -> int | None:
    """Return user_id for the given token, or None if invalid."""
    return active_tokens.get(token)


# ------------------------------------------------------------------ #
#  Health Check                                                        #
# ------------------------------------------------------------------ #

@app.route("/", methods=["GET"])
def index():
    return jsonify({
        "message": "Quantum-Resistant Blockchain Wallet API",
        "version": "1.0",
        "status": "online",
        "endpoints": [
            "POST /register", "POST /login",
            "GET /profile/<id>", "GET /balance/<id>",
            "GET /chain", "GET /verify",
            "POST /send_transaction", "POST /mine",
            "GET /transactions", "GET /block/<index>",
            "GET /search", "GET /pending"
        ]
    })


# ------------------------------------------------------------------ #
#  Authentication Endpoints                                            #
# ------------------------------------------------------------------ #

@app.route("/register", methods=["POST"])
def register():
    """
    Register a new user.
    Body: { username, password }
    Response: { user_id, username, message }
    """
    data = request.get_json()
    if not data:
        return jsonify({"message": "Request body required"}), 400

    username = data.get("username", "").strip()
    password = data.get("password", "").strip()

    if not username or not password:
        return jsonify({"message": "Username and password are required"}), 400

    if len(username) < 3:
        return jsonify({"message": "Username must be at least 3 characters"}), 400

    if len(password) < 6:
        return jsonify({"message": "Password must be at least 6 characters"}), 400

    # Hash password with Werkzeug
    password_hash = generate_password_hash(password)

    # Create user in DB (starts with 1000 PKC balance)
    user_id = create_user(username, password_hash)
    if user_id == -1:
        return jsonify({"message": "Username already exists"}), 400

    # Generate Kyber keys for this user
    kyber_keys = kyber_keygen()

    # Create a Lamport wallet for this user
    wallet_info = create_user_wallet()
    create_profile(
        user_id, 
        wallet_info["address"], 
        kyber_public_key=kyber_keys["public_key"], 
        kyber_secret_key=kyber_keys["secret_key"]
    )

    print(f"[REGISTER] New user: {username} (ID: {user_id}, wallet: {wallet_info['address'][:16]}...)")

    return jsonify({
        "user_id": user_id,
        "username": username,
        "message": "User registered successfully"
    }), 201


@app.route("/login", methods=["POST"])
def login():
    """
    Login a user.
    Body: { username, password }
    Response: { user_id, username, token, message }
    """
    data = request.get_json()
    if not data:
        return jsonify({"message": "Request body required"}), 400

    username = data.get("username", "").strip()
    password = data.get("password", "").strip()

    if not username or not password:
        return jsonify({"message": "Username and password are required"}), 400

    user = get_user_by_username(username)
    if not user:
        return jsonify({"message": "Invalid username or password"}), 401

    if not check_password_hash(user["password_hash"], password):
        return jsonify({"message": "Invalid username or password"}), 401

    token = generate_token(user["id"])
    print(f"[LOGIN] User: {username} (ID: {user['id']})")

    return jsonify({
        "user_id": user["id"],
        "username": user["username"],
        "token": token,
        "message": "Login successful"
    }), 200


@app.route("/logout", methods=["POST"])
def logout():
    """Invalidate the current session token."""
    token = request.headers.get("Authorization", "").replace("Bearer ", "")
    if token in active_tokens:
        del active_tokens[token]
    return jsonify({"message": "Logged out successfully"}), 200


@app.route("/verify_password", methods=["POST"])
def verify_password():
    """Verify a user's password without logging in."""
    data = request.get_json()
    user_id = data.get("user_id")
    password = data.get("password", "")
    user = get_user_by_id(user_id)
    if user and check_password_hash(user["password_hash"], password):
        return jsonify({"valid": True}), 200
    return jsonify({"valid": False, "message": "Invalid password"}), 401

# ------------------------------------------------------------------ #
#  Profile & Balance Endpoints                                         #
# ------------------------------------------------------------------ #

@app.route("/profile/<int:user_id>", methods=["GET"])
def get_user_profile(user_id: int):
    """
    Get user profile including wallet address and balance.
    Response: { user_id, username, wallet_address, balance, created_at }
    """
    profile = get_profile(user_id)
    if not profile:
        return jsonify({"message": "User not found"}), 404

    return jsonify({
        "user_id": profile["user_id"],
        "username": profile["username"],
        "wallet_address": profile.get("wallet_address"),
        "balance": float(profile["balance"]),
        "created_at": str(profile.get("profile_created_at", ""))
    }), 200


@app.route("/balance/<int:user_id>", methods=["GET"])
def get_user_balance(user_id: int):
    """
    Get the current balance for a user.
    Response: { user_id, balance }
    """
    user = get_user_by_id(user_id)
    if not user:
        return jsonify({"message": "User not found"}), 404

    balance = get_balance(user_id)
    return jsonify({
        "user_id": user_id,
        "balance": balance
    }), 200


# ------------------------------------------------------------------ #
#  Blockchain Endpoints                                                #
# ------------------------------------------------------------------ #

@app.route("/chain", methods=["GET"])
def get_chain():
    """
    Get the full blockchain.
    Response: { blocks: [...], length, is_valid }
    """
    blocks = [b.to_dict() for b in blockchain.chain]
    return jsonify({
        "blocks": blocks,
        "length": len(blocks),
        "is_valid": blockchain.is_chain_valid()
    }), 200


@app.route("/verify", methods=["GET"])
def verify_chain():
    """
    Verify blockchain integrity.
    Response: { valid, message, total_blocks, total_transactions }
    """
    report = validate_chain_report(blockchain)
    return jsonify(report), 200


@app.route("/block/<int:index>", methods=["GET"])
def get_block(index: int):
    """
    Get a single block by its index.
    Response: block dict with summary
    """
    block_dict = blockchain.search_by_index(index)
    if block_dict is None:
        return jsonify({"message": f"Block {index} not found"}), 404

    summary = get_block_summary(block_dict)
    return jsonify(summary), 200


@app.route("/pending", methods=["GET"])
def get_pending():
    """Get all pending (unconfirmed) transactions."""
    pending = blockchain.get_pending_transactions()
    return jsonify({
        "pending_transactions": pending,
        "count": len(pending)
    }), 200


# ------------------------------------------------------------------ #
#  Transaction Endpoints                                               #
# ------------------------------------------------------------------ #

@app.route("/send_transaction", methods=["POST"])
def send_transaction():
    """
    Create, sign, and queue a transaction.

    Body: {
        user_id: int,
        recipient: str (wallet address),
        amount: float,
        message: str (optional)
    }

    Response: { message, transaction, new_balance }
    """
    data = request.get_json()
    if not data:
        return jsonify({"message": "Request body required"}), 400

    user_id = data.get("user_id")
    recipient = data.get("recipient", "").strip()
    amount = data.get("amount")
    message = data.get("message", "").strip()

    password = data.get("password", "").strip()

    # Validate inputs
    if not user_id or not recipient or amount is None or not password:
        return jsonify({"message": "user_id, recipient, amount, and password are required"}), 400

    try:
        amount = float(amount)
        if amount <= 0:
            raise ValueError
    except (TypeError, ValueError):
        return jsonify({"message": "Amount must be a positive number"}), 400

    # Get sender info and verify password
    user = get_user_by_id(user_id)
    if not user:
        return jsonify({"message": "User not found"}), 404
        
    if not check_password_hash(user["password_hash"], password):
        return jsonify({"message": "Invalid wallet password"}), 401

    sender_address = get_wallet_address(user_id)
    if not sender_address:
        return jsonify({"message": "Wallet not found for this user"}), 404

    # Check balance
    current_balance = get_balance(user_id)
    if current_balance < amount:
        return jsonify({
            "message": f"Insufficient balance. Available: {current_balance:.2f} PKC"
        }), 400

    # Deduct sender balance immediately
    new_balance = current_balance - amount
    update_balance(user_id, new_balance)

    # Create and sign the transaction using the server wallet
    import time

    # If a message is provided, encrypt it using the recipient's Kyber public key
    encrypted_payload = None
    if message:
        recipient_keys = get_kyber_keys_by_wallet(recipient)
        if recipient_keys and recipient_keys.get("kyber_public_key"):
            encrypted_payload = kyber_encrypt_payload({"message": message}, recipient_keys["kyber_public_key"])
        else:
            print(f"[TX] Warning: Recipient {recipient[:16]}... has no Kyber public key. Message will not be encrypted.")
            # We could choose to abort, but for demo let's just ignore or fail.
            # We'll fail to enforce Kyber.
            return jsonify({"message": "Recipient has no Kyber public key registered. Cannot encrypt message."}), 400

    tx = Transaction(
        sender=sender_address,
        recipient=recipient,
        amount=amount,
        timestamp=time.time(),
        encrypted_payload=encrypted_payload
    )

    # Sign with server wallet (educational demo — in production client signs)
    # The signature is applied AFTER Kyber encryption, demonstrating both!
    public_key_snap = miner_wallet.get_public_key()
    signature = miner_wallet.sign(tx.get_signable_string())
    tx.signature = signature

    # Queue transaction
    tx_dict = tx.to_dict()
    blockchain.add_pending_transaction(tx_dict)

    print(f"[TX] {user['username']} sent {amount} PKC -> {recipient[:16]}... | Balance: {new_balance:.2f}")

    return jsonify({
        "message": "Transaction added to pending pool",
        "transaction": tx_dict,
        "new_balance": new_balance
    }), 201


@app.route("/mine", methods=["POST"])
def mine_block():
    """
    Mine a new block containing all pending transactions.

    Body: { miner_address: str }  (optional - for reward)
    Response: { message, block, mined_transactions }
    """
    data = request.get_json() or {}
    miner_address = data.get("miner_address", "")

    # Check if there's anything to mine (excluding rewards)
    if not blockchain.get_pending_transactions():
        return jsonify({
            "message": "No pending transactions to mine.",
            "mined_transactions": 0
        }), 400

    # Add mining reward
    if miner_address:
        import time
        reward_tx = {
            "tx_id": str(uuid.uuid4()),
            "sender": "SYSTEM",
            "recipient": miner_address,
            "amount": 50.0,
            "timestamp": time.time(),
            "encrypted_payload": None,
            "signature": "SYSTEM_REWARD"
        }
        blockchain.add_pending_transaction(reward_tx)

    # Snapshot pending transactions before mining
    pending = blockchain.get_pending_transactions()

    # Mine the block
    new_block = blockchain.add_block(miner_wallet)

    # Credit receiver balances for each confirmed transaction
    for tx in pending:
        recipient = tx.get("recipient", "")
        amount = float(tx.get("amount", 0))
        if recipient and amount > 0:
            credited = credit_balance_by_wallet(recipient, amount)
            if credited:
                print(f"[MINE] Credited {amount} PKC to {recipient[:16]}...")

    print(f"[MINE] Block #{new_block.index} mined with {len(pending)} transaction(s)")

    return jsonify({
        "message": f"Block #{new_block.index} mined successfully!",
        "block": new_block.to_dict(),
        "mined_transactions": len(pending)
    }), 200


@app.route("/transactions", methods=["GET"])
def get_transactions():
    """
    Get all confirmed transactions.
    Optional query params:
        ?address=<wallet_address> - filter by sender or recipient
        ?limit=<n>                - return last n transactions
    """
    address = request.args.get("address", "")
    limit = request.args.get("limit", type=int)

    if address:
        txns = blockchain.get_transactions_for_address(address)
    else:
        txns = blockchain.get_all_transactions()

    if limit:
        txns = txns[-limit:]

    return jsonify({
        "transactions": list(reversed(txns)),
        "count": len(txns)
    }), 200


@app.route("/add_transaction", methods=["POST"])
def add_transaction():
    """
    Alternative transaction endpoint (directly add a signed transaction dict).
    Body: { sender, recipient, amount }
    """
    data = request.get_json()
    if not data:
        return jsonify({"message": "Request body required"}), 400

    sender = data.get("sender", "")
    recipient = data.get("recipient", "")
    amount = data.get("amount", 0)

    if not sender or not recipient or not amount:
        return jsonify({"message": "sender, recipient, and amount are required"}), 400

    import time
    tx = Transaction(
        sender=sender,
        recipient=recipient,
        amount=float(amount),
        timestamp=time.time()
    )
    public_key_snap = miner_wallet.get_public_key()
    tx.signature = miner_wallet.sign(tx.get_signable_string())

    tx_dict = tx.to_dict()
    blockchain.add_pending_transaction(tx_dict)

    return jsonify({
        "message": "Transaction added",
        "transaction": tx_dict
    }), 201


@app.route("/decrypt_tx/<tx_id>", methods=["GET"])
def decrypt_tx(tx_id: str):
    """
    Decrypt the Kyber encrypted payload of a transaction using the recipient's secret key.
    Query params:
        ?user_id=<user_id> (the recipient attempting to decrypt)
    """
    user_id = request.args.get("user_id", type=int)
    if not user_id:
        return jsonify({"message": "user_id query parameter required"}), 400

    # Find the transaction
    tx = None
    for block in blockchain.chain:
        for t in block.transactions:
            if t.get("tx_id") == tx_id:
                tx = t
                break
        if tx: break
        
    if not tx:
        # Also check pending
        for t in blockchain.get_pending_transactions():
            if t.get("tx_id") == tx_id:
                tx = t
                break

    if not tx:
        return jsonify({"message": "Transaction not found"}), 404

    if not tx.get("encrypted_payload"):
        return jsonify({"message": "Transaction does not contain an encrypted payload"}), 400

    recipient_wallet = tx.get("recipient")
    caller_wallet = get_wallet_address(user_id)

    if recipient_wallet != caller_wallet:
        return jsonify({"message": "Only the recipient can decrypt this transaction"}), 403

    kyber_keys = get_kyber_keys(user_id)
    if not kyber_keys or not kyber_keys.get("kyber_secret_key"):
        return jsonify({"message": "User does not have a Kyber secret key"}), 400

    try:
        decrypted_data = kyber_decrypt_payload(tx["encrypted_payload"], kyber_keys["kyber_secret_key"])
        return jsonify({
            "message": "Decryption successful",
            "decrypted_data": decrypted_data
        }), 200
    except Exception as e:
        return jsonify({
            "message": "Decryption failed",
            "error": str(e)
        }), 400

# ------------------------------------------------------------------ #
#  Search Endpoint                                                     #
# ------------------------------------------------------------------ #

@app.route("/search", methods=["GET"])
def search():
    """
    Search the blockchain.
    Query params:
        ?type=block|hash|address
        &query=<value>
    Response: { results, found, count, search_type }
    """
    search_type = request.args.get("type", "").lower()
    query = request.args.get("query", "").strip()

    if not search_type or not query:
        return jsonify({"message": "type and query parameters are required"}), 400

    results = []
    found = False

    if search_type == "block":
        try:
            index = int(query)
            block = blockchain.search_by_index(index)
            if block:
                results = [get_block_summary(block)]
                found = True
        except ValueError:
            return jsonify({"message": "Block index must be an integer"}), 400

    elif search_type == "hash":
        block = blockchain.search_by_hash(query)
        if block:
            results = [get_block_summary(block)]
            found = True

    elif search_type == "address":
        txns = blockchain.search_by_address(query)
        results = txns
        found = len(txns) > 0

    else:
        return jsonify({"message": "search type must be: block, hash, or address"}), 400

    return jsonify({
        "results": results,
        "found": found,
        "count": len(results),
        "search_type": search_type,
        "query": query
    }), 200


# ------------------------------------------------------------------ #
#  Dashboard Stats Endpoint                                            #
# ------------------------------------------------------------------ #

@app.route("/stats", methods=["GET"])
def get_stats():
    """Return blockchain summary statistics for the dashboard."""
    stats = get_chain_stats(blockchain)
    return jsonify(stats), 200


# ------------------------------------------------------------------ #
#  Run                                                                 #
# ------------------------------------------------------------------ #

if __name__ == "__main__":
    print("\n[PQC Blockchain Wallet API Server]")
    print("=" * 40)
    print(f"  Database: {os.path.join(os.path.dirname(__file__), 'database', 'database.db')}")
    print(f"  Blockchain: {len(blockchain.chain)} block(s) loaded")
    print(f"  Miner wallet: {miner_wallet.get_address()[:16]}...")
    print("=" * 40)
    print("  Running on: http://127.0.0.1:5000")
    print("  Press Ctrl+C to quit\n")
    app.run(host="0.0.0.0", port=5000, debug=True)
