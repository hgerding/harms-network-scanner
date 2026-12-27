# Start here

Scan only networks you own or have written permission to test.

This program finds the devices on a network and the ports they have open, keeps
every scan, and shows what changed between two scans.

Your first scan:

  1. Open the Adapters page, choose your network and press "Scan this network".
     Its addresses are now filled in on the Scan page.
  2. Press "Start scan". Devices appear while the scan runs.
  3. Every scan is saved. Open History to see it again.

Looking for a device you just plugged in? Scan, plug it in, and scan again. The
new device is marked in green.

Finding things in a list
Click the heading of a column to sort by it, and again to reverse the order.
Type in the search box at the top right, or press Ctrl+F, to see only the lines
with those words: a site, a name, an address, a port or a maker. Clear the box
to see everything.

Choose a topic on the left for more. The question mark on each page, or the F1
key, opens the help for that page.


# The Scan page

What to scan    networks, ranges, addresses or names; see "Targets"
Port list       a ready-made choice of ports, such as web servers
TCP / UDP ports the ports themselves, if you would rather type them
Profile         a name for everything on this page, to use it again

Profiles
Pick a profile, or type a name and press Save. It stays the current one: change
what you like and press Save again to update it. Type another name to save a
copy. If you changed what to scan, Save asks whether to make a new profile. The
line below it says whether there are changes you have not saved.

Site
A name for the place, such as Office or a client. Equal ranges at different
sites have separate histories. Under More options you can add notes, such as the
address and a contact. They are kept in the profile, and History shows them with
every scan of that profile.

Leave out
Addresses that must not be scanned. A new setup has your gateway here: the
router or firewall that connects your network. Some firewalls block a computer
that scans them, and then it loses the internet or the whole network. To scan
the gateway too, empty the field. It stays empty in that setup, and the profile
keeps it that way. "Gateway" puts it back. It is the gateway of the adapter
under "Send from", and follows when you choose another one. The gateway of a
network behind another router is not known; type it yourself.

What was left out is named with the results. A comparison does not call it
missing. Under Settings you can turn this off; the field then starts empty, and
pressing Tab in it fills in the gateway.

Results
Each line is an open port, or a device without any.

  Compare with    marks changes since the scan before it, or since the original
  Show            everything, only what changed, only new devices, only missing
                  devices, or only devices seen before
  Only show devices with open ports    hides the lines that say "none open"

Right-click a line, or use the buttons below the list, to copy the address or
the address with its port. Double-click a line to go there: web pages open in
your browser, and SSH, Remote Desktop and shared folders in the Windows program
for them. The program always asks first.

More options
  Send from          the network adapter to use, with its address range.
                     "Automatic" is the one Windows itself would use, normally
                     your internet connection. With two internet connections,
                     Windows prefers one of them, and you can pick the other
                     here. The list is remembered; press Refresh after
                     connecting a VPN or a dock
  Site notes         see "Site" above
  Find hosts         how to look for devices before checking their ports; see
                     "ARP" for devices that hide
  TCP method         Connect works everywhere; see "SYN scan" for the other
  Timeout, tries, probes at once, per second     see "Speed and accuracy"


# History

Every scan is saved here, also the ones you stopped. Click a scan to see it.

To compare, choose one scan and press "Changes since the scan before" or
"Since the original". Or hold Ctrl and click two scans to compare just those.

  Keep as original   makes this scan the one that later scans of the same
                     targets are compared with. Each target has one original.
  Scan again         puts the settings of the scan on the Scan page. Change what
                     you like, scan, or save them as a profile
  Export CSV         a table for Excel and other spreadsheets
  Export JSON        everything the scan recorded, for other programs
  Delete             removes the chosen scans for good


# Profiles and schedules

A profile is a saved Scan page. Make one there, by typing a name under Profile
and pressing Save. Here you can use it again or remove it.

To repeat a scan, choose a profile, enter the hours between scans and press "Add
schedule". It runs at once and then at that pace, while this window is open. If
the window was closed when a scan was due, it runs when you open it again.

Using another scheduler
Choose a schedule and press "Show command line". It gives these lines to copy:

  Command line     scans the profile once; any scheduler can run it
  Task Scheduler   paste it in a terminal, and Windows repeats the scan at the
                   same pace, whether or not this program is open
  On Linux         the same scan on a Linux computer. It has all the settings
                   written out, because the profile is not known there, and
                   leaves out the network adapter
  Linux cron       the line for cron, the scheduler of Linux. Type "crontab -e"
                   there and paste it as a new line

For the Linux lines, first compile the program on that computer (see README.md)
and copy it to /usr/local/bin. It keeps its own history, so its first scan has
nothing to compare with. "SYN" as the TCP method needs root there.

Let one of the two do the work: pause the schedule here if the other takes over.


# Adapters

The network adapters of this computer, with their addresses and gateway. Choose
one that is up and press "Scan this network" to fill in its network on the Scan
page. The line at the bottom says what this computer cannot do, if anything.


# ARP

On your own network, a computer that wants to reach an address first asks
everybody: "who has 192.168.1.20?" The question is called ARP, and every device
must answer it to be able to use the network. A firewall can hide its ports and
ignore ping, but the device still answers ARP. The answer holds its MAC address.

"Find hosts: Automatically" already uses ARP together with ping and a few ports.
A device that blocks everything else shows as alive, and pointing at it or
opening it says "answered ARP only". It always asks again, so a device that was
just unplugged does not count as present.

"Find hosts: ARP only" uses nothing else. With "none" as TCP ports it makes a
quick, quiet list of what is plugged in:

  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 -p none --discovery arp

Only on your own network
ARP does not travel through a router. For any other range, such as a branch
office or a network behind a VPN, ARP finds nothing and MAC addresses cannot be
seen. The program warns when you choose "ARP only" for such addresses, and you
can still go ahead. What counts as your own network is every network on the
Adapters page, or only those of the adapter chosen under "Send from".

To scan another range with ARP, run the program on a computer in that network.
For ranges your computer is not in, choose "Automatically".

"TCP method" is something else: it is how ports are checked once a device is
found.


# MAC addresses and makers

Every network adapter has a MAC address, and its first half says who made the
adapter. That helps to tell which device is which. Turn on "Show network
adapters (MAC)" on the Scan page or in History to see both. The choice is
remembered.

  b8:27:eb:12:34:56  Raspberry Pi Foundation

Some devices show "random or virtual address". Phones and many
laptops make up an address so that they cannot be followed, and virtual machines
have no real one. Nobody can look up the maker of those.

Only devices on your own network segment show a MAC address, because it does not
travel through a router.

Where the list comes from
IEEE, the organization that hands out these addresses, publishes who got them.
The program comes with a copy. Looking up an address happens on this computer;
your addresses are not sent anywhere.

Updating the list
On the Settings page, press "Update list". The program asks first, and then
downloads the newest list from standards-oui.ieee.org. It never does so by
itself. The new list is checked before it replaces the old one.

Without internet, download these files on another computer and press "Import
file" for each. What a file does not mention stays as it was.

  https://standards-oui.ieee.org/oui/oui.csv
  https://standards-oui.ieee.org/oui28/mam.csv
  https://standards-oui.ieee.org/oui36/oui36.csv

On the command line:

  harms-network-scanner-windows-gui-only makers show
  harms-network-scanner-windows-gui-only makers show b8:27:eb:12:34:56
  harms-network-scanner-windows-gui-only makers update
  harms-network-scanner-windows-gui-only makers import oui.csv mam.csv oui36.csv


# Settings

Scans and makers
Where every scan is saved, and how old the list of adapter makers is; see "Where
scans are kept" and "MAC addresses and makers".

Menu
Along the top of the window, or at its side.

Start with the defaults
The program opens with the Scan page as you left it. Tick this to start with the
defaults every time. "Reset" on the Scan page does that once. Neither touches
your profiles, port lists and saved scans.

Leave out the gateway
Puts your router or firewall under "Leave out" in every new setup, on the Scan
page and on the command line. It is on at first. Profiles keep what they were
saved with.

Clear settings, Erase all scans
To start over; see "Where scans are kept". Clearing the settings keeps your
scans, and erasing the scans keeps your settings.

My port lists
Name the ports you often look for. Press "Choose ports" to choose them, or type
them, then give the list a name and press "Save list". Your lists come first
under "Port list" on the Scan page. To change a list, click it, edit the ports
and save it under the same name.


# Targets

  192.168.1.0/24                  a whole network, 256 addresses
  192.168.1.77/24                 the same; the whole network is scanned
  192.168.1/24                    the same
  192.168.1.*                     the same; * stands for all numbers
  192.168.1.0 255.255.255.0       the same, with a netmask
  192.168.*.*                     65,536 addresses
  192.168.1.10-20                 from .10 to .20
  192.168.1.250-192.168.2.5       any range
  192.168.1.10                    one device
  printer.local                   a name, looked up when the scan starts
  2001:db8::10                    IPv6, one address or a small range

The number after the slash is the size of the network. A smaller number is a
bigger network, and it doubles each step:

  /32  1 address      /28  16      /24  256      /23  512      /16  65,536

Most home and office networks use /24. Don't know yours? The Adapters page shows
the networks of this computer and can fill them in.

Separate several targets with commas, spaces or new lines. An address listed
twice is scanned once. Text after # is ignored, so you can add notes.

A scan holds at most 1,048,576 addresses. An IPv6 network cannot be swept; list
the devices you know.


# Ports and port lists

  22,80,8000-8100     these ports
  quick               the 18 ports most often found open (the default):
                      21-23, 25, 53, 80, 110, 135, 139, 443, 445, 465, 587, 993,
                      995, 3389, 8080, 9100
  common              about 130 well-known services
  web                 usual web ports
  well-known          1 to 1023
  all                 1 to 65535
  none                only find devices

These work for TCP. For UDP, type ports or use common; the default is none.

A port list is a name for the ports you are after. The window offers them under
"Port list". On the command line their names are:

  quick  popular-50  common  exposed
  web  rdp  remote-access  file-sharing  mail  databases  dns  network-services
  directory  printers  cameras  smart-home  phones  management  containers
  well-known  all  none

The first line holds mixed lists of ports that people look for most, for when
you do not know what is on a network; "exposed" are services that are often left
open by mistake. The others go deeper into one kind of service. The mixed lists
were picked by hand and are not a measured ranking.

Make your own on the Settings page: press "Choose ports", click the ports you
want, type a name and press "Save list". Or on the command line:

  harms-network-scanner-windows-gui-only ports save doors -p 80,554,8000-8010
  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 --port-list doors

Your lists stay when you install a newer version. To use them on another
computer or in version 1, press "Export lists" and "Import lists", or:

  harms-network-scanner-windows-gui-only ports export my-port-lists.json
  harms-network-scanner-windows-gui-only ports import my-port-lists.json


# What the results mean

Devices
  alive     something answered
  down      on your own network segment, nobody answered ARP
  unknown   no answer (silent), which does not prove that nobody is there

Ports
  open      it accepted the connection, or a UDP service replied
  closed    the device is there and refused
  timeout   no answer. For TCP this is usually a firewall. A silent UDP port may
            be open, because most UDP services ignore questions they do not know.

The service name is only the usual use of that port number. The last column is
what the service really said. The program sends text only to plain web ports; it
just listens to the others.

Comparisons
Only ports that both scans really checked are compared, so scanning more ports
does not produce false "new" ports. Differences in settings are listed first.


# Speed and accuracy

  Timeout          -t 1000   milliseconds to wait for an answer
  Extra tries      -r 1      tries again when nothing answers
  Probes at once   -c 256    lower it if results differ from run to run
  Per second       --rate N  at most N probes per second, for slow links and VPNs
  Silent addresses --skip-unknown   do not check their ports; faster, but it
                             misses devices that hide from discovery


# SYN scan

A SYN scan never completes a connection. It needs administrator or root rights,
and on Windows also Npcap (npcap.com). It works for IPv4 over Ethernet or Wi-Fi.
The normal connect scan finds the same open ports without any of that.


# Command line

Everything the window does also works from a terminal, and both share the same
saved scans, profiles and port lists.

Open a terminal in the folder with the program. In PowerShell, start each line
with .\ as in:

  .\harms-network-scanner-windows-gui-only scan 192.168.1.0/24

The examples below leave out the .\ to stay readable. They use 192.168.1.0/24;
put your own network there. This shows which networks you are on:

  harms-network-scanner-windows-gui-only interfaces

This guide works there too. The first line lists the topics, the others read one:

  harms-network-scanner-windows-gui-only guide
  harms-network-scanner-windows-gui-only guide targets
  harms-network-scanner-windows-gui-only guide command line


A BASIC SCAN

A whole network, with the 18 most common ports on each device:

  harms-network-scanner-windows-gui-only scan 192.168.1.0/24

One device:

  harms-network-scanner-windows-gui-only scan 192.168.1.10

A part of a network, and two networks at once:

  harms-network-scanner-windows-gui-only scan 192.168.1.10-50
  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 192.168.2.0/24

Everything except some addresses:

  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 -x 192.168.1.1,192.168.1.50

Your own router or firewall is left out by itself, and a note says so. With it,
and it alone:

  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 --include-gateway
  harms-network-scanner-windows-gui-only scan 192.168.1.1

Only find the devices, without looking at ports:

  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 -p none

See what a scan would do, without sending anything:

  harms-network-scanner-windows-gui-only describe 192.168.1.0/24


CHOOSING PORTS

One port, several ports, or a range:

  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 -p 80
  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 -p 22,80,443
  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 -p 8000-8100

Every port of one device (this takes longer):

  harms-network-scanner-windows-gui-only scan 192.168.1.10 -p all

UDP ports, here together with DNS over TCP:

  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 -p 53 -u 53,123,161

A port list by name, for web servers or Remote Desktop:

  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 --port-list web
  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 --port-list rdp

See all lists, make your own, and use it:

  harms-network-scanner-windows-gui-only ports list
  harms-network-scanner-windows-gui-only ports save doors -p 80,554,8000-8010
  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 --port-list doors


SAVED SCANS

Every scan is saved and has a number. List them, show the latest, show number 3,
and delete number 3:

  harms-network-scanner-windows-gui-only history
  harms-network-scanner-windows-gui-only show
  harms-network-scanner-windows-gui-only show 3
  harms-network-scanner-windows-gui-only delete 3


WHAT CHANGED

Scan, plug in the device you are looking for, then scan again with --diff:

  harms-network-scanner-windows-gui-only scan 192.168.1.0/24
  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 --diff

Compare the latest scan with the one before it, or any two scans:

  harms-network-scanner-windows-gui-only diff
  harms-network-scanner-windows-gui-only diff 5 --since 2

Keep scan 2 as the original, and compare a new scan with it from then on:

  harms-network-scanner-windows-gui-only original 2
  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 --diff --original


KEEPING A LOG OF CHANGES

Make a profile once, and let every scan of it add its changes to a file. The
file grows; nothing in it is overwritten.

  harms-network-scanner-windows-gui-only profile save home 192.168.1.0/24

Changes since the scan before it. Run it every hour and each part of the file
says what changed in that hour; run it every 24 hours and it says what changed
that day:

  harms-network-scanner-windows-gui-only scan --profile home --save-changes C:\Scans\changes.txt

Changes since the beginning. Keep the first scan as the original, here number 1,
and every later scan says what is different from that one:

  harms-network-scanner-windows-gui-only original 1
  harms-network-scanner-windows-gui-only scan --profile home --original --save-changes C:\Scans\since-start.txt

Name a folder instead of a file, ending in \, to get a separate file for every
scan, with the date in its name:

  harms-network-scanner-windows-gui-only scan --profile home --save-changes C:\Scans\

Let Windows run the first one every day. Use your own path to the program:

  schtasks /Create /TN "Network changes" /SC DAILY /MO 1 /TR
    "C:\Projects\harms-network-scanner-windows-gui-only\target\release\harms-network-scanner-windows-gui-only.exe
    scan -q --profile home --save-changes C:\Scans\changes.txt"

Type that as one line. For every hour, use /SC HOURLY instead of /SC DAILY.


EXPORTING

Save a scan for Excel, or with every detail for another program:

  harms-network-scanner-windows-gui-only show 3 -o csv > scan.csv
  harms-network-scanner-windows-gui-only show 3 -o json > scan.json

Scan and export in one step, without progress messages:

  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 -q -o csv > scan.csv


PROFILES

Save the options of a scan under a name, then use them again:

  harms-network-scanner-windows-gui-only profile save home 192.168.1.0/24 --port-list web
  harms-network-scanner-windows-gui-only scan --profile home

Change one thing for this scan only:

  harms-network-scanner-windows-gui-only scan --profile home -p all

List and remove:

  harms-network-scanner-windows-gui-only profile list
  harms-network-scanner-windows-gui-only profile remove home


REPEATING A SCAN

Scan a profile every 6 hours, for as long as this keeps running:

  harms-network-scanner-windows-gui-only schedule add home --every 6h
  harms-network-scanner-windows-gui-only schedule run

Show the command line to use in another scheduler, for schedule number 1:

  harms-network-scanner-windows-gui-only schedule command 1

The same for a Linux computer, with the settings written out and a line for cron:

  harms-network-scanner-windows-gui-only schedule command 1 --linux

Or let the other scheduler start this one, which runs what is due and stops:

  harms-network-scanner-windows-gui-only schedule run --once


SLOW OR UNRELIABLE NETWORKS

Wait longer, try again, and send less at once:

  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 -t 3000 -r 2 -c 50


HELP

  harms-network-scanner-windows-gui-only --help
  harms-network-scanner-windows-gui-only scan --help

Ctrl-C stops a scan and keeps what it found; a second Ctrl-C quits at once.
Results go to stdout and messages to stderr. Exit codes: 0 done, 1 failed,
2 wrong usage, 130 stopped.


# Where scans are kept

Every scan goes into one database file by itself; you never have to save one.
The Settings page shows where that file is and can open the folder.

  Windows   scans     %LOCALAPPDATA%\harms-network-scanner-windows-gui-only\scans.db
            settings  %APPDATA%\harms-network-scanner-windows-gui-only\settings.json
  Linux     scans     ~/.local/share/harms-network-scanner-windows-gui-only/scans.db
            settings  ~/.config/harms-network-scanner-windows-gui-only/settings.json

Paste a Windows path in the address bar of File Explorer to go there. Settings
hold your profiles and port lists. To make a backup, copy both files while the
program is closed.

To begin again, use "Clear settings" or "Erase all scans" on the Settings page.
Each says what will be lost, asks first, and puts a backup beside the file, with
the date in its name. On the command line, without --yes they only say what would
be lost:

  harms-network-scanner-windows-gui-only clear settings
  harms-network-scanner-windows-gui-only clear history --yes

To get a backup back, close the program, delete or rename scans.db or
settings.json, and give the backup that name. To destroy the scans for good,
delete the backup too.

To keep both files in a folder of your choice, start the program with
--data-dir, and use the same folder each time:

  harms-network-scanner-windows-gui-only --data-dir C:\Scans

Files you make yourself go where you say: the export buttons ask for a place,
and on the command line you type it, as in "show 3 -o csv > C:\Scans\scan.csv".


# Limits

The window exists on Windows only. On Linux this is a command line program.
Ping covers IPv4 only on Windows. IPv6 devices there are found through TCP.
MAC addresses appear for devices on your own segment.
