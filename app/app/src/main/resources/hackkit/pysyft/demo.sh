export HOME="$HK_WORK" PATH="$HK_WORK/bin:$PATH" # PySyft runs approved jobs through uv
mkdir "$HK_WORK/bin"; ln -s "$HK_ROOT/uv/bin/uv" "$HK_WORK/bin/uv"
say "A researcher asks, the data owner approves"
python review_flow.py "$HK_WORK"
