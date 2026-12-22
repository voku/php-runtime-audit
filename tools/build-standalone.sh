#!/usr/bin/env bash
#
# Builds one static Linux executable that runs the audit without an installed PHP:
# the official PHP source, compiled with musl, plus the PHAR from tools/build-phar.php.
#
# Usage: bash tools/build-standalone.sh [output-file]
# Needs: PHP 8.2+ with Composer (to build the PHAR), a C compiler, make, musl-tools, curl and xz.
#
# The executable contains this PHP, so raise the version and rebuild when PHP publishes security fixes.
# Take the checksum of the .tar.xz file from https://www.php.net/releases/.
set -euo pipefail

php_version=8.4.29
php_sha256=f9b561a9990affaf48d0bec376a6b8c15c3324db0eac178b2a90a31bd285db47

fail() {
    echo "build-standalone: $1" >&2
    exit 1
}

[ "$#" -le 1 ] || fail 'usage: bash tools/build-standalone.sh [output-file]'
[ "$(uname -s)" = Linux ] || fail 'the executable can only be built on Linux.'
for tool in php composer curl sha256sum tar xz make musl-gcc strip readelf; do
    command -v "$tool" >/dev/null || fail "$tool is missing (musl-gcc is in the musl-tools package)."
done

root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
output=${1:-${TMPDIR:-/tmp}/php-runtime-audit}
output_directory=$(cd "$(dirname "$output")" && pwd) || fail 'the output directory must already exist.'
output=$output_directory/$(basename "$output")
[ ! -d "$output" ] || fail 'the output path is a directory.'
licenses=$output.licenses.txt

build=$(mktemp -d)
trap 'rm -rf -- "$build"' EXIT

echo "Downloading PHP $php_version..."
curl --fail --silent --show-error --location --proto '=https' --retry 3 \
    --output "$build/php.tar.xz" "https://www.php.net/distributions/php-$php_version.tar.xz"
echo "$php_sha256  $build/php.tar.xz" | sha256sum --check --quiet \
    || fail 'the PHP source does not match its pinned SHA-256 checksum.'
mkdir "$build/php"
tar -xJf "$build/php.tar.xz" -C "$build/php" --strip-components=1

echo 'Building the PHAR...'
# A copy, because the PHAR needs production dependencies only and the checkout may have others.
mkdir "$build/project"
cp -R "$root/bin" "$root/resources" "$root/src" "$root/tools" "$root/composer.json" "$root/composer.lock" "$root/LICENSE" "$build/project/"
composer install --working-dir="$build/project" --no-dev --no-interaction --prefer-dist --no-progress --quiet
php -d phar.readonly=0 "$build/project/tools/build-phar.php" "$build/php-runtime-audit.phar"

echo "Compiling PHP $php_version..."
if ! (
    cd "$build/php"
    CC=musl-gcc CFLAGS='-Os -fPIE' LDFLAGS=-static-pie ./configure \
        --disable-all --disable-cgi --disable-cli --disable-phpdbg --enable-embed=static \
        --enable-ctype --enable-filter --enable-phar --without-pcre-jit \
        --prefix=/nonexistent --with-config-file-path=/nonexistent
    make -j"$(nproc)"
) >"$build/php.log" 2>&1; then
    tail -n 40 "$build/php.log" >&2
    fail 'PHP could not be compiled.'
fi

musl-gcc -Os -Wall -fPIE -static-pie -Wl,-z,relro,-z,now,-z,noexecstack "-Wa,-I$build" \
    -isystem "$build/php" -isystem "$build/php/main" -isystem "$build/php/Zend" -isystem "$build/php/TSRM" \
    -o "$build/php-runtime-audit" "$root/tools/standalone/main.c" "$build/php/libs/libphp.a" -lm
strip "$build/php-runtime-audit"

if readelf --program-headers --dynamic "$build/php-runtime-audit" | grep -E 'INTERP|NEEDED'; then
    fail 'the executable is not static.'
fi
"$build/php-runtime-audit" --help >/dev/null || fail 'the executable does not run.'

{
    echo 'php-runtime-audit contains the software below.'
    echo 'This product includes PHP software, freely available from <http://www.php.net/software/>.'
    for file in "$root/LICENSE" "$build/php/LICENSE" "$build/php/Zend/LICENSE" "$build/php/README.REDIST.BINS" \
        "$build/php/ext/date/lib/LICENSE.rst" \
        /usr/share/doc/musl/copyright "$build"/project/vendor/opis/*/LICENSE; do
        [ -s "$file" ] || fail "license text is missing: $file"
        printf '\n===== %s =====\n\n' "${file#"$build/"}"
        cat "$file"
    done
} >"$build/licenses.txt"
sed -i "s#===== $root/LICENSE =====#===== php-runtime-audit/LICENSE =====#" "$build/licenses.txt"

install -m 0755 "$build/php-runtime-audit" "$output"
install -m 0644 "$build/licenses.txt" "$licenses"
echo "Built $output ($(stat -c %s "$output") bytes, $(uname -m), PHP $php_version) and $licenses."
