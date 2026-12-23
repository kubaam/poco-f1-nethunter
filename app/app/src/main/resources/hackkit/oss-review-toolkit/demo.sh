# On a phone kernel the bundled SQLite picks the Android library, so point it to the Linux one.
python3 -m zipfile -e "$(ls "$HK_DIR"/ort-102.0.0/lib/sqlite-jdbc-*.jar)" "$HK_WORK/sqlite"
export JAVA_OPTS="-Xmx1g -Dorg.sqlite.lib.path=$HK_WORK/sqlite/org/sqlite/native/Linux/aarch64 -Dorg.sqlite.lib.name=libsqlitejdbc.so" ORT_DATA_DIR="$HK_WORK/ort" ORT_CONFIG_DIR="$HK_WORK/ort-config"
mkdir -p "$HK_WORK/project" "$HK_WORK/ort-config"; cd "$HK_WORK/project"
git init -q -b main .
echo '<project xmlns="http://maven.apache.org/POM/4.0.0"><modelVersion>4.0.0</modelVersion><groupId>com.example</groupId><artifactId>shop</artifactId><version>1.0</version><dependencies><dependency><groupId>org.slf4j</groupId><artifactId>slf4j-api</artifactId><version>2.0.13</version></dependency></dependencies></project>' > pom.xml
say "Listing packages and their declared licenses, this takes a minute"
"$HK_DIR/ort-102.0.0/bin/ort" -P ort.analyzer.enabledPackageManagers=Maven analyze -i . -o "$HK_WORK/result" -f JSON >"$HK_WORK/ort.log" 2>&1
jq -re '.analyzer.result.packages[] | "\(.id): \(.declared_licenses | join(", "))"' "$HK_WORK/result/analyzer-result.json"
