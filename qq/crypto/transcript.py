"""SHA-256 Fiat-Shamir transcript for converting SHVZK arguments into NIZKs."""

from __future__ import annotations

import hashlib
from typing import Iterable

from qq.crypto.group import GROUP_ORDER, Point, Scalar


class Transcript:
    """Domain-separated Fiat-Shamir transcript using SHA-256."""

    def __init__(self, domain: str = "Quisquis-NIZK-v1") -> None:
        self._hasher = hashlib.sha256()
        self.append_bytes(b"domain", domain.encode("utf-8"))

    def append_bytes(self, label: bytes, data: bytes) -> None:
        self._hasher.update(len(label).to_bytes(4, "little"))
        self._hasher.update(label)
        self._hasher.update(len(data).to_bytes(8, "little"))
        self._hasher.update(data)

    def append_int(self, label: bytes, value: int) -> None:
        self.append_bytes(label, value.to_bytes(8, "little", signed=True))

    def append_point(self, label: bytes, point: Point) -> None:
        self.append_bytes(label, point.to_bytes())

    def append_points(self, label: bytes, points: Iterable[Point]) -> None:
        for idx, pt in enumerate(points):
            self.append_point(label + f"[{idx}]".encode("ascii"), pt)

    def append_scalar(self, label: bytes, scalar: Scalar) -> None:
        self.append_bytes(label, scalar.to_bytes())

    def append_scalars(self, label: bytes, scalars: Iterable[Scalar]) -> None:
        for idx, sc in enumerate(scalars):
            self.append_scalar(label + f"[{idx}]".encode("ascii"), sc)

    def challenge_bytes(self, label: bytes, length: int = 64) -> bytes:
        """Derive challenge bytes and ratchet transcript state to preserve domain separation."""
        self.append_bytes(b"chal_label", label)
        out = bytearray()
        counter = 0
        base_state = self._hasher.copy()
        while len(out) < length:
            h = base_state.copy()
            h.update(counter.to_bytes(4, "little"))
            out.extend(h.digest())
            counter += 1
        result = bytes(out[:length])
        self.append_bytes(b"chal_out", result)
        return result

    def challenge_scalar(self, label: bytes, non_zero: bool = True) -> Scalar:
        """Derive a uniformly reduced Fiat-Shamir challenge scalar in F_p."""
        while True:
            wide = self.challenge_bytes(label, 64)
            val = int.from_bytes(wide, "little") % GROUP_ORDER
            if not non_zero or val != 0:
                return Scalar(val)
            label = label + b"!"
