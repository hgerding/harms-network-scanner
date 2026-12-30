# The scanner on OPNsense

OPNsense is built on FreeBSD, so the FreeBSD version of Harm's Network Scanner runs on it. There is no window on a
firewall; you type commands and read the results in the terminal, or save them as a report.

**This is an extra program on your firewall, not an official OPNsense plugin.** OPNsense does not know it, does not
update it, and does not support it. It starts no service, opens no port and changes no setting of OPNsense. It only
runs while you use it. If you would rather keep your firewall as it is, run the scanner on a computer in the network.

You need OPNsense for 64-bit Intel or AMD processors. It was tested on FreeBSD 14.3 and 15.1; OPNsense 26.7 is built on 15.1.

## 1. Open a terminal on the firewall

With a screen and keyboard, or the console of a virtual machine: log in as `root` and choose 8, "Shell".

From another computer:

1. In OPNsense, open System, Settings, Administration, and go to "Secure Shell".
2. Turn on the server, root login and password login. Under "Listen Interfaces" choose only LAN. Never open this to the
   internet. Save.
3. In PowerShell or Terminal, type `ssh root@` and the address of your firewall, such as `ssh root@192.168.1.1`. Log in,
   and choose 8, "Shell".

Turn these off again when you are done.

## 2. Install it

```
cd /root
fetch https://github.com/hgerding/harms-network-scanner/releases/download/v@VERSION@/harms-network-scanner-@VERSION@-freebsd-command-line-x86_64.tar.gz
fetch https://github.com/hgerding/harms-network-scanner/releases/download/v@VERSION@/harms-network-scanner-@VERSION@-checksums.txt
grep freebsd harms-network-scanner-@VERSION@-checksums.txt > check.txt
sha256sum -c check.txt
tar xzf harms-network-scanner-@VERSION@-freebsd-command-line-x86_64.tar.gz
cd harms-network-scanner-freebsd
./harms-network-scanner --version
```

Version 0.11.102 has no file with all checksums. Fetch the file with the name of the package and `.sha256` behind it, and
use that one after `sha256sum -c`.

The line with `sha256sum` has to end in OK. If it does not, delete the file and do not run it.

If the firewall may not go to the internet, download both files on your computer and copy them over from there. Then go on
with the line that starts with `grep`:

```
scp harms-network-scanner-@VERSION@-* root@192.168.1.1:/root/
```

If it says "Permission denied" when you start it: `chmod +x harms-network-scanner`.

## 3. The first scan

Scan your own LAN, with its real address in place of this one:

```
./harms-network-scanner interfaces
./harms-network-scanner scan 192.168.1.0/24
```

The first command shows the adapters of the firewall with their networks. After that:

```
./harms-network-scanner history                               # all saved scans
./harms-network-scanner show 1                                # look at one again
./harms-network-scanner show 1 -o html --save report.html     # save it as a report
./harms-network-scanner guide                                 # the whole guide
```

To get the report, type this on your own computer: `scp root@192.168.1.1:/root/harms-network-scanner-freebsd/report.html .`

## What is different on a firewall

- **It sees more.** The firewall is connected to all your networks, also those that cannot reach each other. A port that is
  open for the firewall is not necessarily open for your other devices.
- **The gateway.** On a computer, the scanner leaves out the gateway, which is your firewall. Here the firewall itself is
  "this computer", and its gateway is the router of your internet provider. So nothing is left out of a scan of your LAN.
- **Do not scan the WAN side.** Those addresses belong to your provider and to other people.
- **Alarms.** Intrusion detection on the firewall can report the scan. That is what it is for.
- **SYN scans** work without anything extra, because you are root: add `--technique syn`.
- A device that was unplugged within the last 20 minutes can show as "unknown", because FreeBSD remembers it that long.

## Updates and backups

An update of OPNsense replaces its own files and normally leaves `/root` alone, so the program and your scans stay. After a
big update, check it with `./harms-network-scanner --version`. If it no longer starts, get the newest package. A backup of the
OPNsense settings does not contain the program or your scans, and a new installation starts without them.

To update the scanner, do step 2 again with the newer version. Your scans and settings stay.

## Remove it

```
rm -r /root/harms-network-scanner-freebsd /root/harms-network-scanner-*-freebsd-command-line-x86_64.tar.gz /root/harms-network-scanner-*-checksums.txt /root/check.txt
rm -r /root/.config/harms-network-scanner /root/.local/share/harms-network-scanner
```

The second line deletes your settings and saved scans. Nothing else is left.

Scan only networks you own or have written permission to test.
