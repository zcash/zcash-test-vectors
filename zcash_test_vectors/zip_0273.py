"""ZIP 273 single-key body and commitment helpers.

These take a Bonsai public key, not key-generation inputs. They can be
shared by spending and wallet-derivation vector generators.
"""

from hashlib import blake2b


def single_key_body(public_key):
    if not isinstance(public_key, bytes) or len(public_key) != 40:
        raise ValueError("Bonsai public key must be 40 bytes")
    return b"\x28" + public_key + b"\xba"


def script_commitment(body):
    return blake2b(body, digest_size=32, person=b"ZcashIP273Script").digest()


def single_key_receiver(public_key):
    return b"\x01" + script_commitment(single_key_body(public_key))
