# Boulder itself needs x86-64, Docker and a database. Pebble is Let's Encrypt's own small ACME test server.
hk_bin pebble https://github.com/letsencrypt/pebble/releases/download/v2.10.3/pebble-linux-arm64.tar.gz 1dc8fa9b1dd68529eb62fe685d3a40d5929cea8a17fefbff0940aed0901a1a47 pebble-linux-arm64/linux/arm64/pebble
hk_bin lego https://github.com/go-acme/lego/releases/download/v5.10.3/lego_v5.10.3_linux_arm64.tar.gz 0332bfe7917da3799c1d0e0cba9e4720bdcb757cd7bd2d25495580079be42999
