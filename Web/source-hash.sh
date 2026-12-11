#!/bin/sh
# Prints one fingerprint of every source file the scanner is built from, so
# start.sh can tell when it needs rebuilding (file dates are unreliable after
# a copy from another computer).
cd "$(dirname "$0")/.."
find PortScanner/Engine Web/Scanner -name '*.swift' -type f | LC_ALL=C sort | xargs shasum | shasum | cut -d ' ' -f 1
