say "Ben is in the web team"
zed validate before.yaml
say "Ben left: one relationship is gone, so is every permission that came from it"
zed validate after-ben-left.yaml
printf '%-28s %-7s %s\n' "" before after "ana edits site (admin)" yes yes "ben edits site (web team)" yes no "guest views site" no no
