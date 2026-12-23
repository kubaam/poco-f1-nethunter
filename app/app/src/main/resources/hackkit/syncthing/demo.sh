export STNOUPGRADE=1 HOME="$HK_WORK"
for d in a b; do syncthing generate --home="$HK_WORK/$d" >/dev/null 2>&1; mkdir "$HK_WORK/$d-files"; done
id() { syncthing device-id --home="$HK_WORK/$1" 2>/dev/null; }
A="$(id a)" B="$(id b)"
start() { # name, GUI port, sync port
  sed -i -e "s|<listenAddress>[^<]*</listenAddress>|<listenAddress>tcp://127.0.0.1:$3</listenAddress>|" -e 's|AnnounceEnabled>true|AnnounceEnabled>false|g' \
    -e 's|<relaysEnabled>true|<relaysEnabled>false|' -e 's|<natEnabled>true|<natEnabled>false|' -e 's|<urAccepted>0|<urAccepted>-1|' "$HK_WORK/$1/config.xml"
  syncthing serve --home="$HK_WORK/$1" --no-browser --gui-address="127.0.0.1:$2" >"$HK_WORK/$1.log" 2>&1 &
}
start a 18384 22100; start b 18385 22101
api() { # name, port, method, path, body
  curl -fs -X "$3" -H "X-API-Key: $(sed -n 's|.*<apikey>\(.*\)</apikey>.*|\1|p' "$HK_WORK/$1/config.xml")" "http://127.0.0.1:$2/rest/$4" -d "${5:-}"; }
wait_for api a 18384 GET system/ping; wait_for api b 18385 GET system/ping
join() { # name, GUI port, other device, other sync port
  api "$1" "$2" PUT "config/devices/$3" "{\"deviceID\":\"$3\",\"addresses\":[\"tcp://127.0.0.1:$4\"]}"
  api "$1" "$2" PUT config/folders/docs "{\"id\":\"docs\",\"path\":\"$HK_WORK/$1-files\",\"fsWatcherDelayS\":1,\"rescanIntervalS\":5,\"versioning\":{\"type\":\"simple\",\"params\":{\"keep\":\"5\"}},\"devices\":[{\"deviceID\":\"$A\"},{\"deviceID\":\"$B\"}]}"; }
echo "version 1" > "$HK_WORK/a-files/note.txt"
join a 18384 "$B" 22101; join b 18385 "$A" 22100
wait_for test -f "$HK_WORK/b-files/note.txt"; say "Device B received: $(cat "$HK_WORK/b-files/note.txt")"
sleep 2; echo "version 2" > "$HK_WORK/a-files/note.txt"
wait_for grep -q "version 2" "$HK_WORK/b-files/note.txt"
echo "After an edit, B still has the old copy: $(cat "$HK_WORK"/b-files/.stversions/note*)"
