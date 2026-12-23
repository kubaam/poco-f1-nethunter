package articles

# Nothing is readable unless a rule below says so.
default allow := false

allow if {
	input.action == "read"
	input.article.status == "published"
}
