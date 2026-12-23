"""Private daily histogram of feature use.

Privacy unit: one user for one day. Each user counts at most once per feature
and for at most MAX_FEATURES features, so one person can change little.

A privacy reviewer decides: epsilon and delta, the privacy unit, MAX_FEATURES,
and how many days may be released before the total budget is spent.
Learning example only: Python's floating point noise is not hardened for production.
"""
import random
from collections import Counter

import dp_accounting

EPSILON, DELTA, MAX_FEATURES = 1.0, 1e-6, 2
FEATURES = ("search", "export", "share")

rng = random.SystemRandom()
events = [(user, rng.choice(FEATURES)) for user in range(500) for _ in range(5)]

per_user: dict[int, set[str]] = {}
for user, feature in events:
    chosen = per_user.setdefault(user, set())
    if len(chosen) < MAX_FEATURES:
        chosen.add(feature)
true_counts = Counter(feature for chosen in per_user.values() for feature in chosen)

sensitivity = MAX_FEATURES ** 0.5
sigma = sensitivity * dp_accounting.get_sigma_gaussian(EPSILON, DELTA)
print(f"epsilon={EPSILON} delta={DELTA} noise sigma={sigma:.2f}")
for feature in FEATURES:
    noisy = max(0, round(true_counts[feature] + rng.gauss(0, sigma)))
    print(f"{feature:8} published={noisy}")
assert sigma > 0 and all(len(chosen) <= MAX_FEATURES for chosen in per_user.values())
