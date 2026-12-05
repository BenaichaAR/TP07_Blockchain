"""Authenticated messages between parties (the TP2 idea, simplified).

Every party has an Ed25519 key pair. A setup step (playing the CA of TP1-TP2) gives each party
its private key and the list of all public keys. Every message is signed by its sender and
checked against the sender's public key before it is used, so a party cannot be impersonated
and a message cannot be changed on the way.
"""

import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def new_keypair() -> tuple[bytes, bytes]:
    """(private key, public key) as raw bytes, so they can be passed to another process."""
    sk = Ed25519PrivateKey.generate()
    return sk.private_bytes_raw(), sk.public_key().public_bytes_raw()


def _encode(body: dict) -> bytes:
    return json.dumps(body, sort_keys=True).encode()


def sign(private_key: bytes, body: dict) -> dict:
    """Wrap `body` (which must contain "from") with the sender's signature."""
    sig = Ed25519PrivateKey.from_private_bytes(private_key).sign(_encode(body))
    return {"body": body, "sig": sig.hex()}


def open_signed(msg: dict, public_keys: list[bytes]) -> dict:
    """Return the body if it carries a valid signature of the party named in "from"."""
    body = msg["body"]
    try:
        pk = Ed25519PublicKey.from_public_bytes(public_keys[body["from"]])
        pk.verify(bytes.fromhex(msg["sig"]), _encode(body))
    except (InvalidSignature, KeyError, IndexError, TypeError, ValueError) as e:
        raise ValueError("rejected message: bad signature or unknown sender") from e
    return body
