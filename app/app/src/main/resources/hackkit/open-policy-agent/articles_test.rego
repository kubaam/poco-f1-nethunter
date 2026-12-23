package articles_test

import data.articles

test_published_page_is_readable if articles.allow with input as {"action": "read", "article": {"status": "published"}}

test_draft_is_denied if not articles.allow with input as {"action": "read", "article": {"status": "draft"}}

test_missing_label_is_denied if not articles.allow with input as {"action": "read", "article": {}}

test_edit_is_denied if not articles.allow with input as {"action": "edit", "article": {"status": "published"}}
