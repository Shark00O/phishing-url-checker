import pytest

from core.phone_blocklist import edit_personal, listed, local_key, phone_evidence


def evaluate(n, seed, mine=None, base=0):
    result = {"score": base, "reasons": [], "info": []}
    phone_evidence(result, n, seed, mine)
    return result


def test_valid_example_number_has_metadata_without_points(tmp_path):
    r = evaluate("+91 98765 43210", tmp_path / "s")
    assert r["score"] == 0
    assert all(
        any(s.startswith(k) for s in r["info"])
        for k in ("Region: IN", "Type:", "Carrier:")
    )


def test_impossible_format(tmp_path):
    assert evaluate("+1 20255501420000", tmp_path / "s")["score"] == 20
    assert evaluate("+91 1234567", tmp_path / "s")["score"] == 15


def test_local_and_seed_matches_count_once(tmp_path):
    n = "+1 202 555 0142"  # Reserved fictional number.
    seed, mine = tmp_path / "seed", tmp_path / "personal"
    edit_personal(seed, n, True)
    edit_personal(mine, n, True)
    r = evaluate(n, seed, mine, 20)
    assert r["score"] == 60 and "Added by you." in r["info"]
    edit_personal(mine, n, False)
    assert listed(seed, local_key(n))
    assert "Added by you." not in evaluate(n, seed, mine)["info"]
    edit_personal(mine, "98765 43210", True)
    assert evaluate("+91 9876543210", seed, mine)["score"] == 40
    edit_personal(mine, "9876543210", False)
    assert evaluate("+91 9876543210", seed, mine)["score"] == 0


def test_empty_personal_number(tmp_path):
    with pytest.raises(ValueError):
        edit_personal(tmp_path / "mine", "", True)
