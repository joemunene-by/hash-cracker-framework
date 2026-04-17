"""Crack engine — parallel candidate evaluation with perf-optimized strategies."""

from __future__ import annotations

import multiprocessing
import time
from collections.abc import Iterator

from tqdm import tqdm

from hashcracker.attacks.base import AttackBase
from hashcracker.hashes import FAST_ALGOS, apply_salt, compute_hex, verify_slow
from hashcracker.session import SessionState, save

# ---------------------------------------------------------------------------
# Worker state — populated per-process by the pool initializer so we don't
# pickle algo/targets/salt on every candidate.
# ---------------------------------------------------------------------------
_W: dict = {}


def _init_fast_worker(algo: str, target_set: set[str], salt: str | None, fmt: str) -> None:
    _W["algo"] = algo
    _W["targets"] = target_set
    _W["salt"] = salt
    _W["fmt"] = fmt


def _fast_worker(candidate: str):
    salted = apply_salt(candidate, _W["salt"], _W["fmt"])
    try:
        h = compute_hex(_W["algo"], salted).lower()
    except ValueError:
        return None
    if h in _W["targets"]:
        return (h, candidate)
    return None


def _init_slow_worker(algo: str, targets: list[str], salt: str | None, fmt: str) -> None:
    _W["algo"] = algo
    _W["targets"] = targets
    _W["salt"] = salt
    _W["fmt"] = fmt


def _slow_worker(candidate: str):
    salted = apply_salt(candidate, _W["salt"], _W["fmt"])
    for t in _W["targets"]:
        try:
            if verify_slow(_W["algo"], salted, t):
                return (t, candidate)
        except ValueError:
            return None
    return None


# ---------------------------------------------------------------------------
# Public engine
# ---------------------------------------------------------------------------

class HashCracker:
    """Orchestrates a parallel attack against one or more target hashes."""

    def __init__(
        self,
        targets: list[str],
        algo: str,
        attack: AttackBase,
        *,
        threads: int = 0,
        salt: str | None = None,
        salt_format: str = "{salt}{pw}",
        save_state_path: str | None = None,
        save_every: int = 100_000,
        resume_from: int = 0,
    ):
        self.targets = [t.strip() for t in targets if t.strip()]
        self.algo = algo.lower()
        self.attack = attack
        self.threads = threads if threads > 0 else max(1, multiprocessing.cpu_count())
        self.salt = salt
        self.salt_format = salt_format
        self.save_state_path = save_state_path
        self.save_every = save_every
        self.resume_from = resume_from
        self.results: dict[str, str] = {}

    def _candidate_stream(self) -> Iterator[str]:
        it = self.attack.candidates()
        # Skip past already-processed candidates when resuming.
        for _ in range(self.resume_from):
            try:
                next(it)
            except StopIteration:
                return
        yield from it

    def run(self) -> dict[str, str]:
        is_fast = self.algo in FAST_ALGOS
        if is_fast:
            target_set = {t.lower() for t in self.targets}
            init_fn, init_args, worker = (
                _init_fast_worker,
                (self.algo, target_set, self.salt, self.salt_format),
                _fast_worker,
            )
        else:
            init_fn, init_args, worker = (
                _init_slow_worker,
                (self.algo, list(self.targets), self.salt, self.salt_format),
                _slow_worker,
            )

        remaining = set(self.targets) - set(self.results)
        start = time.time()
        checked = self.resume_from
        total = self.attack.total()

        pool = multiprocessing.Pool(
            processes=self.threads, initializer=init_fn, initargs=init_args
        )
        chunk = 5000 if is_fast else 64
        bar = tqdm(
            total=total,
            initial=self.resume_from,
            unit="cand",
            smoothing=0.05,
            disable=False,
            desc=f"{self.attack.name()}/{self.algo}",
        )

        try:
            for result in pool.imap_unordered(worker, self._candidate_stream(), chunksize=chunk):
                checked += 1
                bar.update(1)
                if result is not None:
                    key, plain = result
                    # For fast algos, key is the hex hash (target identifier).
                    # For slow algos, key is the full target string.
                    matched_target = None
                    if is_fast:
                        for t in list(remaining):
                            if t.lower() == key:
                                matched_target = t
                                break
                    else:
                        matched_target = key
                    if matched_target is not None:
                        self.results[matched_target] = plain
                        remaining.discard(matched_target)
                        bar.write(f"[+] CRACKED: {matched_target}  ->  {plain}")
                        if not remaining:
                            break

                if self.save_state_path and checked % self.save_every == 0:
                    self._snapshot(checked)
        except KeyboardInterrupt:
            bar.write("[!] Interrupted by user.")
            if self.save_state_path:
                self._snapshot(checked)
        finally:
            pool.terminate()
            pool.join()
            bar.close()

        elapsed = time.time() - start
        rate = (checked - self.resume_from) / elapsed if elapsed else 0
        print(
            f"[*] {checked:,} candidates checked in {elapsed:.2f}s "
            f"({rate:,.0f} H/s) | {len(self.results)}/{len(self.targets)} cracked"
        )
        return self.results

    def _snapshot(self, progress: int) -> None:
        if not self.save_state_path:
            return
        state = SessionState(
            mode=self.attack.name(),
            algo=self.algo,
            attack_args={},  # populated by CLI layer
            salt=self.salt,
            salt_format=self.salt_format,
            targets=list(self.targets),
            results=dict(self.results),
            progress=progress,
        )
        save(state, self.save_state_path)
