from pathlib import Path

from hashcracker.session import SessionState, load, save


def test_round_trip(tmp_path: Path):
    state = SessionState(
        mode="MaskAttack",
        algo="md5",
        attack_args={"mask": "?l?l?d"},
        salt=None,
        salt_format="{salt}{pw}",
        targets=["deadbeef" * 4],
        results={},
        progress=12345,
    )
    path = tmp_path / "session.json"
    save(state, str(path))
    restored = load(str(path))
    assert restored.mode == state.mode
    assert restored.algo == state.algo
    assert restored.progress == 12345
    assert restored.attack_args == {"mask": "?l?l?d"}
