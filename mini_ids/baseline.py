"""Learns normal bandwidth and flags sustained, unusually high use."""

from __future__ import annotations

from collections import deque
from statistics import median


class BandwidthBaseline:
    """Modified z-score using the median and MAD (median absolute deviation).

    A mean and standard deviation are pulled up by the very spikes we want to find.
    The median barely moves, so one burst does not hide the next one.
    """

    def __init__(self, window: int = 120, threshold: float = 6.0, min_bytes: int = 1_000_000, sustain: int = 3):
        self.threshold = threshold
        self.min_bytes = min_bytes
        self.sustain = sustain
        self.warmup = max(10, window // 4)
        self.history: deque[int] = deque(maxlen=window)
        self.streak = 0

    def score(self, value: int) -> float:
        if len(self.history) < self.warmup:
            return 0.0
        centre = median(self.history)
        mad = median(abs(v - centre) for v in self.history)
        # On a quiet network MAD is close to 0, which would make tiny changes look huge.
        spread = max(mad, centre * 0.05, 1024)
        return 0.6745 * (value - centre) / spread

    def update(self, value: int) -> tuple[float, bool]:
        """Adds one reading (bytes per second). Returns its score and whether to alert."""
        score = self.score(value)
        unusual = score >= self.threshold and value >= self.min_bytes
        self.streak = self.streak + 1 if unusual else 0
        self.history.append(value)
        return score, self.streak == self.sustain
