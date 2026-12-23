"""Tiny private training run on synthetic data, on the CPU.

Inputs needed before any privacy loss can be reported: number of examples,
batch size, epochs, noise multiplier and delta. Nothing below is guessed:
the accountant computes epsilon from exactly those values.
"""
import numpy as np
import tensorflow as tf
from tensorflow_privacy import DPKerasSGDOptimizer
from tensorflow_privacy.privacy.analysis.compute_dp_sgd_privacy_lib import compute_dp_sgd_privacy_statement

EXAMPLES, BATCH, EPOCHS, NOISE, CLIP, DELTA = 512, 32, 2, 1.1, 1.0, 1e-3

rng = np.random.default_rng(0)
x = rng.normal(size=(EXAMPLES, 4)).astype("float32")
y = (x.sum(axis=1) > 0).astype("float32").reshape(-1, 1)

model = tf.keras.Sequential([tf.keras.layers.Dense(1, input_shape=(4,))])
model.compile(
    optimizer=DPKerasSGDOptimizer(l2_norm_clip=CLIP, noise_multiplier=NOISE, num_microbatches=BATCH, learning_rate=0.2),
    # One loss per example, so each example's gradient can be clipped on its own.
    loss=tf.keras.losses.BinaryCrossentropy(from_logits=True, reduction=tf.keras.losses.Reduction.NONE),
    metrics=[tf.keras.metrics.BinaryAccuracy(threshold=0.0)],
)
model.fit(x, y, batch_size=BATCH, epochs=EPOCHS, verbose=2)
print(compute_dp_sgd_privacy_statement(
    number_of_examples=EXAMPLES, batch_size=BATCH, num_epochs=EPOCHS, noise_multiplier=NOISE, delta=DELTA))
