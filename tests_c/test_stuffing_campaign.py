"""The stuffing campaign's calculations, checked against numbers worked out by hand."""
from harness.stuffing_campaign import is_checked, make_pairs, per_hour


def test_guesses_per_hour_from_one_block_period():
    # 15 minute blocks: 4 periods in an hour
    assert per_hour(20) == 80
    assert per_hour(5) == 20
    assert per_hour(0) == 0


def test_blocked_and_refused_answers_are_not_guesses():
    assert [is_checked(s) for s in (200, 401, 403, 429)] == [True, True, False, False]


def test_pairs_are_unique_and_have_the_asked_share_of_valid_ones():
    pairs = make_pairs(1000, 0.05, seed=495)
    assert len(pairs) == 1000 and len({u for u, _, _ in pairs}) == 1000
    assert sum(valid for _, _, valid in pairs) == 50
    # the same seed puts the valid pairs at the same positions
    assert [v for _, _, v in make_pairs(1000, 0.05, seed=495)] == [v for _, _, v in pairs]
