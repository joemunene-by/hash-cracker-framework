import pytest

from hashcracker.attacks.mask import MaskAttack, parse_mask


def test_parse_mask_basic():
    positions = parse_mask("?l?d")
    assert len(positions) == 2
    assert "a" in positions[0]
    assert "0" in positions[1]


def test_parse_mask_literal_and_escape():
    positions = parse_mask("A?d??")
    assert positions[0] == "A"
    assert "9" in positions[1]
    assert positions[2] == "?"


def test_parse_mask_rejects_unknown_token():
    with pytest.raises(ValueError):
        parse_mask("?z")


def test_mask_total_counts_correctly():
    assert MaskAttack("?d?d").total() == 100
    assert MaskAttack("?l?l").total() == 26 * 26


def test_mask_generates_expected_candidates():
    out = list(MaskAttack("?d?d").candidates())
    assert out[0] == "00"
    assert "42" in out
    assert len(out) == 100
