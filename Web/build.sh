#!/bin/sh
# Builds the scanner the web app runs (Web/build/scanner). Run on the Mac.
set -e
cd "$(dirname "$0")/.."
mkdir -p Web/build
swiftc -O PortScanner/Engine/*.swift Web/Scanner/main.swift -o Web/build/scanner
Web/source-hash.sh > Web/build/scanner.source
echo "Built Web/build/scanner"
