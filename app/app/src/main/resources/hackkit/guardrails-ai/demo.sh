export GUARDRAILS_RUN_SYNC=true OTEL_SDK_DISABLED=true
say "Four AI answers: one valid, three that must be replaced"
python recommendation_guard.py
