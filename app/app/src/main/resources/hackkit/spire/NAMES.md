# Identity names (trust domain: example.org)
- `spiffe://example.org/shop/frontend` selector `unix:uid:<frontend user>`
- `spiffe://example.org/shop/worker` selector `unix:uid:<worker user>`
Pattern: `/<product>/<role>`. No host names, because workloads move. The agent renews an identity at about half of its life.
