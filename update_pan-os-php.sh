#!/usr/bin/env bash

script_full_path=$(dirname "$0")

cd $script_full_path

git -c user.name=test -c user.email=test@test.com stash
git clean -f
git -c http.sslVerify=false pull origin main
git submodule init
git -c http.sslVerify=false submodule update --remote

# composer dependencies (composer.json: phpseclib 3 for SSH)
if command -v composer >/dev/null 2>&1; then
    composer install --no-dev --no-interaction
else
    echo "composer not found - install it and run: composer install --no-dev (needed for SSH: type=ssh-connector, gratuitous-arp, url-check lookup=ssh)"
fi
