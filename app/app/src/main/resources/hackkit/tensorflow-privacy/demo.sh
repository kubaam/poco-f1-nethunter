export TF_CPP_MIN_LOG_LEVEL=3 CUDA_VISIBLE_DEVICES=-1
say "Training a tiny model with clipped, noisy gradients"
python tiny_training.py
