"""Private mean of survey scores.

Bounds: every score is clamped to 0..10.
Neighbors: two datasets of the same known size that differ in one person's answer.
Budget: this single release costs EPSILON. A second release costs EPSILON again.
"""
import opendp.prelude as dp

dp.enable_features("contrib")
EPSILON, BOUNDS = 1.0, (0.0, 10.0)
scores = [7.0, 9.0, 4.0, 8.0, 10.0, 6.0, 5.0, 8.0, 7.0, 9.0] * 20

space = dp.vector_domain(dp.atom_domain(T=float, nan=False), size=len(scores)), dp.symmetric_distance()
bounded_mean = space >> dp.t.then_clamp(BOUNDS) >> dp.t.then_mean()
private_mean = dp.binary_search_chain(lambda scale: bounded_mean >> dp.m.then_laplace(scale), d_in=2, d_out=EPSILON)

released = private_mean(scores)
print(f"people={len(scores)} bounds={BOUNDS} epsilon spent={private_mean.map(2):.3f}")
print(f"private mean = {released:.2f}")
assert private_mean.map(2) <= EPSILON + 1e-9
