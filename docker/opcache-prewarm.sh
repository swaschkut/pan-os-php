#!/bin/bash
# docker/opcache-prewarm.sh <pan-os-php folder> <OPcache file cache folder>
# 1. makes sure the PHP of the image has OPcache: loaded already (PHP 8.5: built in), else an opcache.so that is there
#    is loaded, else the package php<version>-opcache - when there is none, the image is built without OPcache
#    (a notice, no error: pan-os-php works the same, only slower)
# 2. fills the OPcache file cache (docker/opcache-cli.ini) when the image is built: a few ordinary calls of pan-os-php
#    on a test configuration of the image compile the files a call uses (compiling every file with
#    opcache_compile_file() does not work: the scripts of utils/develop declare the same functions). Afterwards the
#    folder is read-only. A failing call is no error - the cache is then only smaller.
set -u
tool=${1:-/tools/pan-os-php}; cache=${2:-/opt/pan-os-php-opcache}
has_opcache() { php -r 'exit( extension_loaded( "Zend OPcache" ) ? 0 : 1 );' > /dev/null 2>&1; }
if ! has_opcache; then
    ver=$(php -r 'echo PHP_MAJOR_VERSION . "." . PHP_MINOR_VERSION;')
    so=$(find /usr/lib/php -name opcache.so 2> /dev/null | head -1)
    if [ -n "$so" ] && [ -d "/etc/php/$ver/cli/conf.d" ]; then
        echo "zend_extension=$so" > "/etc/php/$ver/cli/conf.d/05-opcache.ini"
    else
        ( apt-get update && apt-get install -y "php$ver-opcache" ) > /dev/null 2>&1 || true
        apt-get clean > /dev/null 2>&1; rm -rf /var/lib/apt/lists/*
    fi
fi
if ! has_opcache; then
    echo "NOTICE: this PHP has no OPcache - the image is built without the compiled code cache (pan-os-php works the same)"
    exit 0
fi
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
