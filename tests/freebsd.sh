#!/bin/sh
# Uses the finished package on FreeBSD, the way freebsd/OPNSENSE.md says. Run as root, in the folder with the
# package. Needs jq and python3. Usage: sh freebsd.sh FOLDER_OF_THE_TESTS
set -eu
tests=$1
uname -r
# As the release does it, where one file has the checksums of all systems.
{ cat harms-network-scanner-*.sha256; echo "0000  another-system.zip"; } > checksums.txt
grep freebsd checksums.txt > check.txt
sha256sum -c check.txt
tar xzf harms-network-scanner-*-freebsd-command-line-x86_64.tar.gz
program=$PWD/harms-network-scanner-freebsd/harms-network-scanner
ldd "$program"
# Only libraries of the base system, because OPNsense has no others for it.
if ldd "$program" | tail -n +2 | grep -vE "=> /(usr/)?lib/|\[vdso\]"; then exit 1; fi

echo "== as root"
sh "$tests/use.sh" "$program" env

echo "== without root rights"
install -m 755 "$program" /usr/local/bin/harms-network-scanner
id tester > /dev/null 2>&1 || pw useradd tester -m
install -m 755 "$tests/use.sh" /home/tester/use.sh
su -l tester -c "sh use.sh harms-network-scanner"

echo "== devices that answer, that hide, and that have gone"
app="$program --data-dir /tmp/devices"
ifconfig epair0 create
ifconfig epair0a inet 10.77.0.1/24 up
ifconfig epair0b up
for device in 9 "arp 10" "arp 11"; do python3 -I "$tests/fake-device.py" epair0b $device & done
sleep 3
for technique in connect syn; do
  $app scan 10.77.0.9 -p 80,81 --technique $technique -q -o csv | tee ports.csv
  grep "b8:27:eb:00:00:09,.*,80,80,open" ports.csv
  grep "b8:27:eb:00:00:09,.*,81,81,closed" ports.csv
done
$app scan 10.77.0.10-12 -p none -q -o csv | tee hidden.csv
test "$(grep -c "alive,answered ARP only" hidden.csv)" = 2
grep "10.77.0.12,.*down,no ARP reply" hidden.csv
pkill -f "fake-device.py epair0b arp 11"
$app scan 10.77.0.11 -p none -q -o csv | tee gone.csv
grep "10.77.0.11,.*unknown,no reply; it answered ARP earlier" gone.csv
pkill -f fake-device.py
ifconfig epair0a destroy
echo "all is well"
