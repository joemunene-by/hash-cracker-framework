from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterator


class AttackBase(ABC):
    """Abstract base for all attack strategies."""

    @abstractmethod
    def candidates(self) -> Iterator[str]:
        """Yield password candidates to test."""

    def total(self) -> int | None:
        """Return the total candidate count if known (for progress bars), else None."""
        return None

    def name(self) -> str:
        return self.__class__.__name__
