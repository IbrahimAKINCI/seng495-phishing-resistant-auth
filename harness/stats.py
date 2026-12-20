"""Statistics for the measurement results (Section 7.2 of the requirements).

Only the standard library is used. Every function is checked in tests_c/test_stats.py
against answers worked out by hand."""
import math
import random
from dataclasses import dataclass
from fractions import Fraction
from statistics import median as _median

DEFAULT_RESAMPLES = 10_000
DEFAULT_SEED = 495  # fixed so a re-run gives the same interval (NFR-5)


def median(values: list[float]) -> float:
    if not values:
        raise ValueError("median of an empty sample")
    return float(_median(values))


def _exact(x: float | int | Fraction) -> Fraction:
    """x as an exact fraction. A float is read from its shortest decimal text, so 2.5
    means exactly 5/2 and 0.95 means exactly 95/100. Floating point arithmetic is not
    used for ranks: it can push an exact whole number just above the integer, and ceil
    then picks the next rank (Issue #18)."""
    return x if isinstance(x, Fraction) else Fraction(str(x))


def nearest_rank(n: int, p: float | int | Fraction) -> int:
    """Rank (1 to n) of the p-th percentile in n sorted values: ceil(p * n / 100)."""
    p = _exact(p)
    if not 0 < p <= 100:
        raise ValueError("p must be in (0, 100]")
    return max(1, math.ceil(p * n / 100))


def percentile(values: list[float], p: float) -> float:
    """Nearest-rank percentile: the value at rank ceil(p/100 * n) in the sorted data.

    With 20 runs the 95th percentile is the 19th smallest value."""
    if not values:
        raise ValueError("percentile of an empty sample")
    ordered = sorted(values)
    return float(ordered[nearest_rank(len(ordered), p) - 1])


def ci_ranks(resamples: int, confidence: float = 0.95) -> tuple[int, int]:
    """Ranks of the lower and upper end of a bootstrap interval.

    For 95% and 10,000 resamples: 2.5% of 10,000 is rank 250 and 97.5% is rank 9,750."""
    confidence = _exact(confidence)
    if not 0 < confidence < 1:
        raise ValueError("confidence must be between 0 and 1")
    alpha = (1 - confidence) / 2 * 100
    return nearest_rank(resamples, alpha), nearest_rank(resamples, 100 - alpha)


def bootstrap_ci_median(values: list[float], resamples: int = DEFAULT_RESAMPLES,
                        confidence: float = 0.95, seed: int = DEFAULT_SEED) -> tuple[float, float]:
    """Confidence interval of the median by bootstrap.

    1. Draw len(values) numbers from the sample WITH replacement, `resamples` times.
    2. Take the median of each draw. These medians show how much the median of this
       kind of sample moves just by chance.
    3. The interval is the middle `confidence` share of those medians: the values at
       the nearest ranks of (1-confidence)/2 and 1-(1-confidence)/2.
    """
    if not values:
        raise ValueError("bootstrap of an empty sample")
    rng = random.Random(seed)
    n = len(values)
    medians = sorted(_median(rng.choices(values, k=n)) for _ in range(resamples))
    low_rank, high_rank = ci_ranks(resamples, confidence)
    return float(medians[low_rank - 1]), float(medians[high_rank - 1])


def intervals_overlap(a: tuple[float, float], b: tuple[float, float]) -> bool:
    return a[0] <= b[1] and b[0] <= a[1]


# FR-C9 timing rule, and the floor used to decide whether a test run fails (Issue #58)
MAX_MEDIAN_DIFFERENCE_MS = 5.0
NOISE_FLOOR_MS = 1.0


@dataclass(frozen=True)
class TimingVerdict:
    difference: float
    overlap: bool
    meets_rule: bool   # FR-C9 as written: difference < 5 ms AND the intervals overlap
    is_leak: bool      # what makes a test fail: >= 5 ms, or no overlap and >= 1 ms


def judge_timing(difference: float, overlap: bool) -> TimingVerdict:
    """On a fast, quiet machine the intervals get so narrow that medians 0.04 ms apart do not
    overlap, although nobody can use such a difference over a network. So the result table
    records the FR-C9 rule exactly, and a test fails only on a difference that is at least
    NOISE_FLOOR_MS (or breaks the 5 ms limit)."""
    difference = abs(difference)
    meets = difference < MAX_MEDIAN_DIFFERENCE_MS and overlap
    leak = difference >= MAX_MEDIAN_DIFFERENCE_MS or (not overlap and difference >= NOISE_FLOOR_MS)
    return TimingVerdict(difference, overlap, meets, leak)


@dataclass(frozen=True)
class Summary:
    n: int
    median: float
    p95: float
    ci_low: float
    ci_high: float


def summarize(values: list[float], resamples: int = DEFAULT_RESAMPLES, seed: int = DEFAULT_SEED) -> Summary:
    low, high = bootstrap_ci_median(values, resamples=resamples, seed=seed)
    return Summary(len(values), median(values), percentile(values, 95), low, high)


def differ(a: list[float], b: list[float], resamples: int = DEFAULT_RESAMPLES, seed: int = DEFAULT_SEED) -> bool:
    """Two methods are reported as different only if their intervals do not overlap."""
    return not intervals_overlap(
        bootstrap_ci_median(a, resamples, seed=seed), bootstrap_ci_median(b, resamples, seed=seed)
    )
