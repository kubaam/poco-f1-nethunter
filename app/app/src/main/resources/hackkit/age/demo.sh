cd "$HK_WORK"
for name in ana ben outsider; do age-keygen -o "$name.key" 2>/dev/null; done
{ echo "# ana"; age-keygen -y ana.key; echo "# ben"; age-keygen -y ben.key; } > recipients.txt
echo "id,total" > export.csv; echo "1,100" >> export.csv
age -R recipients.txt -o export.csv.age export.csv
say "Ana and Ben can open the dummy export"
for name in ana ben; do age -d -i "$name.key" export.csv.age | cmp - export.csv; echo "$name: ok"; done
refuses age -d -i outsider.key export.csv.age
echo "outsider: refused"
