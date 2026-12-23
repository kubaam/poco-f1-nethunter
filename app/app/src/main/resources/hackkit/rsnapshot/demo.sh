docs="$HK_WORK/documents"; mkdir "$docs"; echo "important" > "$docs/letter.txt"; echo "v1" > "$docs/list.txt"
rsnapshot -c rsnapshot.conf hourly
rm "$docs/letter.txt"; echo "v2" > "$docs/list.txt"
rsnapshot -c rsnapshot.conf hourly
say "letter.txt was deleted. It is still in the older snapshot"
old="$(find "$HK_WORK/snapshots/hourly.1" -name letter.txt)"
cp --update=none "$old" "$docs/"
cat "$docs/letter.txt"; grep -qx v2 "$docs/list.txt"; echo "The newer list.txt was not touched"
