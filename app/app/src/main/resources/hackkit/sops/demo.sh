cd "$HK_WORK"; mkdir -p secrets/staging secrets/production
age-keygen -o staging.key 2>/dev/null; age-keygen -o production.key 2>/dev/null
sed -e "s/STAGING_PUBLIC_KEY/$(age-keygen -y staging.key)/" -e "s/PRODUCTION_PUBLIC_KEY/$(age-keygen -y production.key)/" \
  "$HK_DIR/sops.yaml.example" > .sops.yaml
for env in staging production; do
  echo "db_password: fictional-$env" > "secrets/$env/app.yaml"
  sops encrypt -i "secrets/$env/app.yaml"
done
say "This is what goes to Git"
head -n 2 secrets/production/app.yaml | cut -c1-90
say "The staging key opens staging only"
SOPS_AGE_KEY_FILE=staging.key sops decrypt secrets/staging/app.yaml
SOPS_AGE_KEY_FILE=staging.key refuses sops decrypt secrets/production/app.yaml
echo "production: refused, as it should be"
