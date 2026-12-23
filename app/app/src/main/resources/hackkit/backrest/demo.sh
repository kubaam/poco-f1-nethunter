export BACKREST_PORT=127.0.0.1:19898 BACKREST_CONFIG="$HK_WORK/config.json" BACKREST_DATA="$HK_WORK/data" BACKREST_RESTIC_COMMAND="$HK_BIN/restic" XDG_CACHE_HOME="$HK_WORK/cache"
backrest >"$HK_WORK/backrest.log" 2>&1 &
wait_for curl -fs http://127.0.0.1:19898/
say "The web interface answers"
curl -fs http://127.0.0.1:19898/ | grep -o '<title>.*</title>'
echo "To use it, open Terminal in Kali, run: backrest   and open http://127.0.0.1:9898 in the browser"
