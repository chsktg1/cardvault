#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
rm -rf out
mkdir -p out
find src test -name '*.java' > sources.txt
javac -d out @sources.txt
rm -f sources.txt
echo "== Compiled OK =="
java -cp out com.cardvault.CardVaultTests
