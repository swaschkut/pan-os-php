#!/bin/bash
# docker/opcache-prewarm.sh <pan-os-php folder> <OPcache file cache folder>
# Fills the OPcache file cache (docker/opcache-cli.ini) when the image is built: a few ordinary calls of pan-os-php on
# a test configuration of the image compile the files a call uses (compiling every file with opcache_compile_file()
# does not work: the scripts of utils/develop declare the same functions). Afterwards the folder is read-only.
# Not an error when a call fails - the cache is then only smaller.
set -u
tool=${1:-/tools/pan-os-php}; cache=${2:-/opt/pan-os-php-opcache}
opts="-d opcache.enable_cli=1 -d opcache.file_cache=$cache -d opcache.file_cache_only=1"
mkdir -p "$cache"
work=$(mktemp -d)
cd "$work" || exit 0
# the cache of predefined.xml is not made here (it belongs to the user of a run, not into the image)
export PANOSPHP_PREDEFINED_CACHE=off
cfg="$tool/tests/input/devices-panorama.xml"
for t in address service tag rule securityprofile securityprofilegroup zone device stats; do
    php $opts "$tool/utils/pan-os-php.php" type=$t in="$cfg" location=any > /dev/null 2>&1 || true
done
php $opts "$tool/utils/pan-os-php.php" version > /dev/null 2>&1 || true
cd / && rm -rf "$work"
chmod -R a+rX,go-w "$cache"
echo "OPcache file cache: $(find "$cache" -name '*.bin' | wc -l) compiled files in $cache"
