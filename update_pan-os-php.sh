#!/usr/bin/env bash

# stop when the folder can not be opened: "git clean" below must never run in another one
cd "$(dirname "$0")" || exit 1

git -c user.name=test -c user.email=test@test.com stash
git clean -f
# the certificate of GitHub is checked. A company proxy with TLS inspection: tell git the CA of the company once,
# git config --global http.sslCAInfo <file.pem>
git pull origin main || exit 1

# composer dependencies (composer.json: phpseclib 3 for SSH)
if command -v composer >/dev/null 2>&1; then
    composer install --no-dev --no-interaction
else
    echo "composer not found - install it and run: composer install --no-dev (needed for SSH: type=ssh-connector, gratuitous-arp, url-check lookup=ssh)"
fi
