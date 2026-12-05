"""A tiny append-only ledger used as a public bulletin board for commitments.

One JSON block per line. Each block stores the hash of the previous block, so changing any old
block breaks every hash after it (the same chaining as the TP3 blockchain, without consensus:
one shared file, one writer at a time thanks to a file lock).
"""

import fcntl
import hashlib
import json
from pathlib import Path

GENESIS = "0" * 64


def sha256(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def commit(value: int, salt: str) -> str:
    """Hash commitment to a share. The random salt hides the value, SHA-256 binds it."""
    return sha256(f"{value}|{salt}")


def _block_hash(block: dict) -> str:
    return sha256(json.dumps({k: v for k, v in block.items() if k != "hash"}, sort_keys=True))


class Ledger:
    def __init__(self, path):
        self.path = Path(path)

    def reset(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text("")

    def append(self, author: str, data) -> dict:
        with open(self.path, "a+") as f:
            fcntl.flock(f, fcntl.LOCK_EX)  # parties are separate processes: one writer at a time
            f.seek(0)
            lines = f.read().splitlines()
            prev = json.loads(lines[-1])["hash"] if lines else GENESIS
            block = {"index": len(lines), "prev": prev, "author": author, "data": data}
            block["hash"] = _block_hash(block)
            f.write(json.dumps(block, sort_keys=True) + "\n")
        return block

    def blocks(self) -> list[dict]:
        with open(self.path) as f:
            fcntl.flock(f, fcntl.LOCK_SH)
            return [json.loads(line) for line in f.read().splitlines() if line]

    def verify(self) -> bool:
        """True if no block was changed, removed or inserted since it was appended."""
        prev = GENESIS
        for i, block in enumerate(self.blocks()):
            if block["index"] != i or block["prev"] != prev or block["hash"] != _block_hash(block):
                return False
            prev = block["hash"]
        return True
