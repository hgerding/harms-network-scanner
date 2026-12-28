#!/bin/sh
# Uses the finished program on the network of this computer, as a check on systems like macOS, OpenBSD
# and Linux. Needs jq. Usage: sh tests/use.sh PROGRAM [COMMAND]
# COMMAND starts something as root, such as sudo. Without it the SYN scan has to be refused.
set -eu
program=$1
root=${2:-}
folder=$(mktemp -d)
app="$program --data-dir $folder/data"

echo "== adapters"
$app interfaces
default=$($app interfaces -o json | jq '[.. | objects | select(.default == true)][0]')
name=$(echo "$default" | jq -r .name)
gateway=$(echo "$default" | jq -r '[.gateways[] | select(contains("."))][0]')
own=$(echo "$default" | jq -r '[.networks[] | if type == "string" then . else "\(.address)/\(.prefix)" end | select(contains("."))][0]' | sed 's/\/.*//')
echo "adapter $name, gateway $gateway, own address $own"

echo "== a closed and an open port here"
$app scan 127.0.0.1 -p 1,22 --name self
$app scan 127.0.0.1 -p 1,22 --diff -q

echo "== MAC addresses of a neighbour and of this computer"
$app scan "$gateway,$own" -p quick --include-gateway -q -o csv | tee "$folder/macs.csv"
# On a Mac at GitHub this needs root, because nobody can press Allow there.
test "$(grep -cE "^[0-9]+,($gateway|$own),[^,]*,([0-9a-f]{2}:){5}" "$folder/macs.csv")" -ge 2

echo "== through a chosen adapter"
$app scan "$gateway" -i "$name" -p 53,80 --include-gateway -q -o csv

echo "== nobody at an address that is free"
free=$(echo "$own" | sed 's/\.[0-9]*$/.251/')
$app scan "$free" -p none -q -o json | tee "$folder/free.json"
grep "no ARP reply" "$folder/free.json"

echo "== ping"
$app scan "$gateway" -p none --include-gateway -q -o json | tee "$folder/ping.json"

echo "== IPv6 devices"
$app find-ipv6 -i "$name" || echo "(no IPv6 here)"

echo "== SYN scan"
if [ -n "$root" ]; then
  $root $app scan "$gateway" -p 53,80,1 --technique syn --include-gateway -o csv
else
  ! $app scan "$gateway" -p 53 --technique syn --include-gateway 2> "$folder/syn.txt"
  cat "$folder/syn.txt"
  grep "root rights" "$folder/syn.txt"
fi
rm -rf "$folder"
