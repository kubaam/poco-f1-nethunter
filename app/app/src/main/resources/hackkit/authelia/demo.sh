for name in SESSION_SECRET STORAGE_ENCRYPTION_KEY IDENTITY_VALIDATION_RESET_PASSWORD_JWT_SECRET; do
  export "AUTHELIA_$name=$(openssl rand -hex 32)"
done
echo 'users: {}' > work/users.yml
authelia config validate --config configuration.yml
check() { authelia access-control check-policy --config configuration.yml --verbose "$@" | tee -a work/policy.log | tail -n 3; }
say "Public help site"; check --url https://help.example.com/faq
say "Dashboard, member of admins"; check --url https://dashboard.example.com/ --username erin --groups admins
say "Anything else"; check --url https://other.example.com/ --username erin --groups admins
grep -q bypass work/policy.log; grep -q two_factor work/policy.log; grep -q deny work/policy.log
