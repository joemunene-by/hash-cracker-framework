"""Session save/resume for long-running crack jobs."""

from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field


@dataclass
class SessionState:
    """Snapshot of a cracking run."""

    mode: str
    algo: str
    attack_args: dict  # serialized knobs (wordlist path, charset, mask, etc.)
    salt: str | None
    salt_format: str
    targets: list[str]
    results: dict[str, str] = field(default_factory=dict)
    progress: int = 0  # candidates already consumed from the attack generator

    def to_json(self) -> str:
        return json.dumps(asdict(self), indent=2)

    @classmethod
    def from_json(cls, data: str) -> SessionState:
        return cls(**json.loads(data))


def save(state: SessionState, path: str) -> None:
    tmp = f"{path}.tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        fh.write(state.to_json())
    os.replace(tmp, path)


def load(path: str) -> SessionState:
    with open(path, encoding="utf-8") as fh:
        return SessionState.from_json(fh.read())
