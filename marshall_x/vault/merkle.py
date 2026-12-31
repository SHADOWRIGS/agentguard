"""Merkle tree over the vault's entry hashes (RFC 6962 style).

The hash chain proves order; the Merkle root summarises the whole journal in
one value that can be anchored externally, and an inclusion proof lets an
auditor check ONE decision against an anchored root without the rest of the
journal (log(n) hashes instead of the full trail).

leaf = SHA-256(0x00 || entry_hash), node = SHA-256(0x01 || left || right); an
odd node is promoted unchanged (no duplication, so no CVE-2012-2459 shape).
"""

from __future__ import annotations

import hashlib


def _leaf(h: str) -> bytes:
    return hashlib.sha256(b"\x00" + bytes.fromhex(h)).digest()


def _node(a: bytes, b: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + a + b).digest()


def merkle_root(entry_hashes: list[str]) -> str:
    if not entry_hashes:
        return hashlib.sha256(b"").hexdigest()
    level = [_leaf(h) for h in entry_hashes]
    while len(level) > 1:
        nxt = [_node(level[i], level[i + 1]) for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0].hex()


def inclusion_proof(entry_hashes: list[str], index: int) -> list[tuple[str, str]]:
    """[(side, sibling_hex)] from leaf to root; side is "L" if the sibling is on the left."""
    if not 0 <= index < len(entry_hashes):
        raise IndexError(index)
    level = [_leaf(h) for h in entry_hashes]
    proof: list[tuple[str, str]] = []
    i = index
    while len(level) > 1:
        sib = i ^ 1
        if sib < len(level):
            proof.append(("L" if sib < i else "R", level[sib].hex()))
        nxt = [_node(level[j], level[j + 1]) for j in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level, i = nxt, i // 2
    return proof


def verify_inclusion(entry_hash: str, proof: list[tuple[str, str]] | list[list[str]], root: str) -> bool:
    try:
        acc = _leaf(entry_hash)
        for side, sib in proof:
            s = bytes.fromhex(sib)
            acc = _node(s, acc) if side == "L" else _node(acc, s)
    except ValueError:
        return False
    return acc.hex() == root
