say "Running the decision table as tests"
opa test -v articles.rego articles_test.rego
say "Asking about one draft"
echo '{"action":"read","article":{"status":"draft"}}' | opa eval -f pretty -I -d articles.rego data.articles.allow
