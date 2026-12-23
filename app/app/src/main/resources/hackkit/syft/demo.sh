export SYFT_CHECK_FOR_APP_UPDATE=false
mkdir "$HK_WORK/build"; cd "$HK_WORK"
sbom() { local digest; digest="$(sha256sum build/requirements.txt | cut -c1-12)"; syft scan dir:build -q -o "spdx-json=shop-$digest.spdx.json"; echo "shop-$digest.spdx.json"; }
printf 'flask==3.0.0\nrequests==2.31.0\n' > build/requirements.txt; old="$(sbom)"
printf 'flask==3.0.3\nrequests==2.31.0\nrich==13.7.1\n' > build/requirements.txt; new="$(sbom)"
say "Two inventories, named by content digest: $old $new"
bash "$HK_DIR/compare.sh" "$old" "$new" | tee changes; grep -q '+rich 13.7.1' changes
