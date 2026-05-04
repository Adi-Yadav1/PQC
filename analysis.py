"""
analysis.py - Blockchain analysis utilities for the PQC Blockchain Wallet

Provides summary statistics, block and transaction analytics,
and validation reports for display on the dashboard.
"""

from blockchain import Blockchain


def get_chain_stats(blockchain: Blockchain) -> dict:
    """
    Return high-level statistics about the blockchain.

    Args:
        blockchain: The Blockchain instance.

    Returns:
        dict: {
            total_blocks, total_transactions, pending_transactions,
            is_valid, latest_block_index, latest_block_hash,
            network_status
        }
    """
    stats = blockchain.get_stats()
    stats["network_status"] = "online"
    return stats


def get_block_summary(block_dict: dict) -> dict:
    """
    Produce a human-readable summary of a single block.

    Args:
        block_dict: A block serialized as a dictionary.

    Returns:
        dict: Summary with formatted timestamp and transaction count.
    """
    import datetime
    ts = block_dict.get("timestamp", 0)
    dt = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")

    return {
        "index": block_dict["index"],
        "hash": block_dict["hash"],
        "previous_hash": block_dict["previous_hash"],
        "timestamp": ts,
        "timestamp_human": dt,
        "transaction_count": len(block_dict.get("transactions", [])),
        "transactions": block_dict.get("transactions", []),
        "has_signature": bool(block_dict.get("signature")),
        "miner_key_present": bool(block_dict.get("public_key"))
    }


def get_transaction_summary(tx_dict: dict) -> dict:
    """
    Produce a human-readable summary of a transaction.

    Args:
        tx_dict: A transaction serialized as a dictionary.

    Returns:
        dict: Summary with formatted timestamp and truncated addresses.
    """
    import datetime
    ts = tx_dict.get("timestamp", 0)
    dt = datetime.datetime.fromtimestamp(ts).strftime("%Y-%m-%d %H:%M:%S")

    return {
        "sender": tx_dict.get("sender", ""),
        "sender_short": tx_dict.get("sender", "")[:16] + "...",
        "recipient": tx_dict.get("recipient", ""),
        "recipient_short": tx_dict.get("recipient", "")[:16] + "...",
        "amount": tx_dict.get("amount", 0),
        "timestamp": ts,
        "timestamp_human": dt,
        "block_index": tx_dict.get("block_index"),
        "has_signature": bool(tx_dict.get("signature")),
        "tx_id": tx_dict.get("tx_id", "")
    }


def validate_chain_report(blockchain: Blockchain) -> dict:
    """
    Run full chain validation and return a detailed report.

    Args:
        blockchain: The Blockchain instance.

    Returns:
        dict: {
            valid, message, total_blocks, total_transactions,
            blocks_checked, errors
        }
    """
    is_valid = blockchain.is_chain_valid()
    all_txns = blockchain.get_all_transactions()

    return {
        "valid": is_valid,
        "message": "Blockchain is valid ✓" if is_valid else "⚠ Blockchain integrity check failed",
        "total_blocks": len(blockchain.chain),
        "total_transactions": len(all_txns),
        "blocks_checked": len(blockchain.chain),
        "errors": [] if is_valid else ["Hash or signature mismatch detected"]
    }
