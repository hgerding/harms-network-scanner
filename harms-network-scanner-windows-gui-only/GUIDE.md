# Start here

Scan only networks you own or have written permission to test.
See "Responsible use" in this guide.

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
Type in the search box above the list, or press Ctrl+F, to see only the lines
with those words: a site, a name, an address, a port or a maker. Clear the box
to see everything.

Choose a topic on the left for more. The question mark on each page, or the F1
key, opens the help for that page.


# The Scan page

What to scan    networks, ranges, addresses or names; see "Targets"
Find IPv6       adds the devices nearby that have an IPv6 address; see "IPv6"
TCP / UDP list  ready-made choices of ports, such as web servers, and your own.
                The same lists work for TCP and UDP; UDP starts at none.
                "My lists" opens the place to make your own. After you
                type ports, it says "Save as list" and takes them along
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
Each device has its open ports together, one below the other, with a line under
the device. If there is more than one network, each begins with a heading, such as
"192.168.1.x". The headings show while the list is in the order of the addresses.

  Compare with    marks changes since the scan before it, or since the original
  Show            everything, only what changed, only new devices, only missing
                  devices, or only devices seen before
  Only show devices with open ports    hides the devices that say "none found"

Click an address or a port to open it or to copy it; see "Going to a device".
Right-click a line to copy all of it.

More options
These open below the other fields. Scroll with the wheel of the mouse, the bar at
the side or the Tab key. "Start scan" stays in view. "Fewer options" hides them.

  Send from          the network adapter to use, with its address range.
                     "Automatic" is the one Windows itself would use, normally
                     your internet connection. With two internet connections,
                     Windows prefers one of them, and you can pick the other
                     here. The list is remembered; press Refresh after
                     connecting a VPN or a dock
  Site notes         see "Site" above
  Find hosts         how to look for devices before checking their ports; see
                     "ARP" for devices that hide
  TCP method         Connect works everywhere. The other one requires Npcap on
                     Windows; see "SYN scan"
  Timeout, tries, probes at once, per second     see "Speed and accuracy"


# History

Every scan is saved here, also the ones you stopped. Press "Open" to see one.
"All scans" at the top left, or the Esc key, goes back to the list.

To compare two scans, tick both and press "Compare the two".

  Keep as original   makes this scan the one that later scans of the same
                     targets are compared with. Each target has one original.
  Scan again         puts the settings of the scan on the Scan page. Change what
                     you like, scan, or save them as a profile
  Export CSV         a table for Excel and other spreadsheets
  Export JSON        everything the scan recorded, for other programs
  Delete             removes the scan for good, after asking


# Profiles and schedules

A profile is a saved Scan page. Make one there, by typing a name under Profile
and pressing Save. Here "Load" puts it on the Scan page again, and "Remove"
deletes it.

To repeat a scan, choose a profile, enter the hours between scans and press "Add
schedule". It runs at once and then at that pace, while this window is open. If
the window was closed when a scan was due, it runs when you open it again.

Using another scheduler
Choose a profile, enter the hours and press "See command line". You do not have
to add a schedule for it. A schedule you already have shows the same button on
its line. It gives these lines to copy:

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
nothing to compare with. A SYN scan needs root there, but no Npcap.

Let one of the two do the work: pause the schedule here if the other takes over.


# Adapters

The network adapters of this computer, with their addresses and gateway. Press
"Scan this network" behind one that is up to fill in its network on the Scan
page. "Refresh" looks again after you connect something. The line at the bottom says what this computer cannot do, if anything.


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


# IPv6

Besides an address such as 192.168.1.20 most devices also have IPv6 addresses.
An IPv6 network is far too big to try every address: that would take longer than
a lifetime. "Find IPv6 devices" on the Scan page asks everybody on your own
network at once instead, and adds one address of each device that answers to
what will be scanned. It takes a few seconds. The adapter it used is chosen
under "Send from", because these addresses need that.

  harms-network-scanner-windows-gui-only find-ipv6
  harms-network-scanner-windows-gui-only find-ipv6 -i Wi-Fi

lists all their IPv6 addresses, with the MAC address of each.

It may miss devices. Windows computers, for example, ignore a question that is
sent to everybody unless they have a service that answers it, and some Wi-Fi
networks do not pass it on. Scan the normal range as well to be complete.

You can also type an IPv6 address that you know. On your own network the program
asks for it by Neighbor Discovery, which is to IPv6 what ARP is to IPv4: a
device must answer even when its firewall blocks everything else, and the answer
holds its MAC address. Neither travels through a router.

One device, several addresses
Addresses with the same MAC address belong to one device. When a scan holds both
kinds, they stand together, and the others say "same device as 192.168.1.20".

Addresses that start with fe80
Every IPv6 device has one, but it only means something on one network adapter.
Browsers and most programs cannot open it. Use another address of the device,
such as the IPv4 one it stands with.


# Going to a device

Click an address or a port in the results. A small window says what that port is
for and offers what fits. Nothing opens until you press its button. You can also
copy the address there, with or without its port. With the keyboard, choose a
line with the arrow keys and press Enter.

  Web pages         your own browser
  SSH, Telnet       PuTTY when it is installed, or else the program of Windows
  Remote Desktop    the program of Windows
  Shared folders    File Explorer
  FTP               FileZilla or WinSCP when installed, or else File Explorer
  VNC               TightVNC, RealVNC, UltraVNC or TigerVNC, when installed

What the port said in the scan counts more than its number, so an SSH server on
port 4022 opens with SSH. For a service without such a program, such as a
database or a printer, you can copy the address. For a port nobody knows you can
try the browser.

Windows has a Telnet program, but it is turned off. To turn it on: open Start,
type "Turn Windows features on or off", tick "Telnet Client" and press OK.
Telnet and FTP send passwords unprotected, so others on the network could read
them. Use SSH where the device allows it.


# MAC addresses and makers

Every network adapter has a MAC address, and its first half says who made the
adapter. That helps to tell which device is which. The results on the Scan page
and in History show both. Clear "Show MAC addresses" to hide them; the choice is
remembered.

  b8:27:eb:12:34:56  Raspberry Pi Foundation

Some devices show "random or virtual address". Phones and many laptops make up
an address so that they cannot be followed, and virtual machines have no real
one. Nobody can look up the maker of those.

Only devices on your own network show a MAC address, because it does not travel
through a router. Where it is missing, the list says why: the device is on
another network, it did not answer ARP, "Find hosts" is set to TCP only, or
Windows reported an error, with its number.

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


# Kind of device

The results on the Scan page and in History have a column "Kind of device". It is
a best guess at what answered, such as "Printer" or "Windows computer", with the
reason behind it. The program works it out from what the scan already found:

  what the device says about itself when a port is opened
  open ports that hardly anything else uses, such as 9100 for a printer
  its name, such as "DESKTOP-..." or "iPhone"
  the maker of its network adapter

The first of these that points to one kind decides. Nothing extra is sent. A
guess can be wrong, and the field stays empty when nothing points to one kind.

A scan of more ports gives better guesses. "Popular: common services" in the
list of ports includes those of printers, cameras, phones and storage. A phone
with a random address and no open ports gives nothing to go by.


# Settings

Scans and makers
Where every scan is saved, and how old the list of adapter makers is; see "Where
scans are kept" and "MAC addresses and makers".

Colors
The window is light or dark, as Windows is set for programs under Settings,
Personalization, Colors. With a contrast theme it uses the colors of that theme.
Only the small question boxes of Windows stay light.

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
To start over; see "Start over and backups". Clearing the settings keeps your
scans, and erasing the scans keeps your settings.

My port lists
Name the ports you often look for. Under "New list", type a name, click ports in
the table or type them, and press "Save list". One list works for both TCP and
UDP. "Start from a ready-made list" fills in the ports of a list that comes with
the program, so that you can add some or take some out. Enter "Other ports for
UDP" only if those differ. Your lists come first in
both pull-down lists on the Scan page. "Change" behind a list puts it in the
fields; save it under the same name.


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
  2001:db8::10                    IPv6, one address or a small range; see "IPv6"

The number after the slash is the size of the network. A smaller number is a
bigger network, and it doubles each step:

  /32  1 address      /28  16      /24  256      /23  512      /16  65,536

Most home and office networks use /24. Don't know yours? The Adapters page shows
the networks of this computer and can fill them in.

Separate several targets with commas, spaces or new lines. An address listed
twice is scanned once. Text after # is ignored, so you can add notes.

A scan holds at most 1,048,576 addresses. An IPv6 network cannot
be tried address by address; "Find IPv6 devices" finds what is there.


# Ports and port lists

A port is a numbered door of a device; web pages wait behind 80 and 443, for
example. "Well-known ports" in this guide says what each number is for.

  22,80,8000-8100     these ports
  quick               the 18 ports most often found open (the default):
                      21-23, 25, 53, 80, 110, 135, 139, 443, 445, 465, 587, 993,
                      995, 3389, 8080, 9100
  common              about 130 well-known services
  web                 usual web ports
  well-known          1 to 1023
  all                 1 to 65535
  none                only find devices

These work for UDP too, with the usual UDP ports. The default for UDP is none.

A port list is a name for the ports you are after. The window offers them under
"TCP list" and "UDP list". On the command line their names are:

  quick  popular-50  common  exposed
  web  rdp  remote-access  file-sharing  mail  databases  dns  network-services
  directory  printers  cameras  smart-home  phones  management  vpn  containers
  well-known  all  none

The first line holds mixed lists of ports that people look for most, for when
you do not know what is on a network; "exposed" are services that are often left
open by mistake. The others go deeper into one kind of service. The mixed lists
were picked by hand and are not a measured ranking.

Every list works for TCP and for UDP, your own lists too. Some purposes use other
ports over UDP: "Printers" is 515, 631 and 9100 for TCP but 161, 3702 and 5353
for UDP. The program picks the right ones. The other lists use the same numbers.

UDP starts at none, because few services use it and it is slow to scan: a silent
port gives no answer, so the program has to wait. A list such as "Web servers"
can be chosen for UDP, but hardly anything will answer; a note says so first.

Make your own on the Settings page, under "New list": click the ports you want,
type a name and press "Save list". Or on the command line:

  harms-network-scanner-windows-gui-only ports save doors -p 80,554,8000-8010
  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 -p doors
  harms-network-scanner-windows-gui-only scan 192.168.1.0/24 -p doors -u doors

The first scan uses the list for TCP, the second for TCP and UDP. If UDP needs
other ports than TCP, enter them under "Other ports for UDP", or with -u. Lists
you made before, with TCP and UDP ports, keep both.

There is also --port-list NAME. It sets TCP, and UDP too when the list has UDP
ports entered for it, as dns, network-services, phones, management and vpn do.

Your lists stay when you install a newer version. To use them on another
computer or in version 1, press "Export to a file" and "Import from a file", or:

  harms-network-scanner-windows-gui-only ports export my-port-lists.json
  harms-network-scanner-windows-gui-only ports import my-port-lists.json


# Well-known ports

A port is a numbered door of a device, and each service waits behind its own.
An open port tells what a device probably does: 9100 is a printer, 3389 a
Windows computer that allows Remote Desktop. "both" stands for TCP and UDP.

A number is a custom and not a proof. Any program can use any port, so look at
what the service says as well. The official list of all registered ports is at

  https://www.iana.org/assignments/service-names-port-numbers

    7 TCP  Echo: sends back whatever it gets. Old; switch it off
    9 TCP  Discard: throws away whatever it gets. Old test service
   13 TCP  Daytime: tells the date and time as text. Old and rarely needed
   19 TCP  Chargen: sends endless text. Old, can be abused; switch it off
   21 TCP  FTP: copying files. Old, sends passwords unprotected
   22 TCP  SSH: secure command line and file copying, on Linux and routers
   23 TCP  Telnet: command line without protection. Old devices; use SSH instead
   25 TCP  SMTP: mail servers pass mail to each other here
   37 TCP  Time: an old way to set a clock
   43 TCP  Whois: tells who owns a domain name
   49 TCP  TACACS: sign-in for people who manage network devices
   53 both DNS: turns names such as example.com into addresses
   67 UDP  DHCP server: hands out addresses to devices, often your router
   68 UDP  DHCP client: where a device receives its address
   69 UDP  TFTP: simple file copying, for starting devices and phones
   70 TCP  Gopher: a forerunner of the web
   79 TCP  Finger: tells who is signed in. Old; switch it off
   80 TCP  HTTP: web pages without encryption, also of printers and routers
   81 TCP  HTTP: a second web page, often of cameras
   88 both Kerberos: sign-in for Windows domains
  102 TCP  ISO-TSAP: industrial controllers, such as Siemens S7
  110 TCP  POP3: collecting mail, without encryption
  111 both RPC bind: tells which port a Linux or Unix service uses, such as NFS
  113 TCP  Ident: tells which user made a connection. Old
  119 TCP  NNTP: newsgroups
  123 UDP  NTP: setting the clock
  135 TCP  Windows RPC: Windows programs talking to each other
  137 UDP  NetBIOS names: how old Windows networks find computers by name
  138 UDP  NetBIOS messages: old Windows networks
  139 TCP  NetBIOS sessions: Windows file sharing, the old way
  143 TCP  IMAP: reading mail on the server, without encryption
  161 UDP  SNMP: reading the state of switches, printers and other devices
  162 UDP  SNMP alerts: where devices report trouble
  179 TCP  BGP: internet providers' routers exchanging routes
  264 TCP  BGMP: some Check Point firewalls
  389 both LDAP: a directory of users and computers, such as Active Directory
  427 TCP  SLP: finding services, such as on VMware hosts and old Macs
  443 both HTTPS: secure web pages; over UDP the newer QUIC
  445 TCP  SMB: Windows shared folders and printers. Never open to the internet
  464 both Kerberos passwords: changing a password in a Windows domain
  465 TCP  SMTPS: sending mail, encrypted
  500 UDP  IKE: setting up an IPsec VPN
  502 TCP  Modbus: industrial controllers and meters. Has no password
  512 TCP  rexec: running commands from afar. Old and unprotected
  513 TCP  rlogin: remote command line. Old and unprotected
  514 both rsh over TCP: old, unprotected. Syslog over UDP: collects logs
  515 TCP  LPD: printing, the old way
  520 UDP  RIP: routers exchanging routes, the old way
  543 TCP  klogin: remote command line with Kerberos. Old
  548 TCP  AFP: file sharing of older Macs
  554 TCP  RTSP: live video, typically of cameras and recorders
  587 TCP  Mail submission: mail programs sending mail
  593 TCP  Windows RPC through the web, such as old Exchange servers
  623 both IPMI: managing a server even when it is off. Keep it private
  631 TCP  IPP: printing, the modern way
  636 TCP  LDAPS: the directory of 389, encrypted
  646 TCP  LDP: providers' routers
  830 TCP  NETCONF: configuring routers and switches
  853 TCP  DNS over TLS: name lookups, encrypted
  873 TCP  rsync: copying and backing up files, often without a password
  902 TCP  VMware: managing virtual machines
  989 TCP  FTPS data: file copying, encrypted
  990 TCP  FTPS: file copying, encrypted
  993 TCP  IMAPS: reading mail on the server, encrypted
  995 TCP  POP3S: collecting mail, encrypted
 1025 TCP  Windows RPC: often used by older Windows
 1080 TCP  SOCKS: a proxy that passes on connections of others
 1194 both OpenVPN: a VPN
 1400 TCP  Sonos: speakers
 1433 TCP  Microsoft SQL Server: a database
 1434 UDP  Microsoft SQL Server: tells which databases there are
 1521 TCP  Oracle: a database
 1701 UDP  L2TP: a VPN
 1720 TCP  H.323: video meetings and internet phones
 1723 TCP  PPTP: an old VPN that is no longer safe
 1812 UDP  RADIUS: sign-in for Wi-Fi and VPNs
 1813 UDP  RADIUS accounting: keeps track of who was connected
 1883 TCP  MQTT: messages of smart home and other small devices
 1900 UDP  SSDP: how TVs, routers and media players find each other
 2000 TCP  Cisco SCCP: Cisco desk phones
 2049 both NFS: file sharing of Linux and Unix
 2082 TCP  cPanel: managing a website, without encryption
 2083 TCP  cPanel: managing a website, encrypted
 2121 TCP  FTP on another port
 2222 TCP  SSH on another port
 2375 TCP  Docker without protection: whoever reaches it owns the computer
 2376 TCP  Docker, encrypted
 2379 TCP  etcd: the memory of a Kubernetes cluster
 3000 TCP  Web pages of programs in development, and Grafana
 3128 TCP  Web proxy, such as Squid
 3260 TCP  iSCSI: disks over the network
 3268 TCP  LDAP global catalog: the directory of a whole Windows forest
 3269 TCP  LDAP global catalog, encrypted
 3306 TCP  MySQL and MariaDB: databases
 3389 both RDP: Windows Remote Desktop. Keep it off the internet
 3478 UDP  STUN: helps calls and video through a router
 3690 TCP  Subversion: storing source code
 3702 UDP  WS-Discovery: how Windows finds printers and cameras
 4443 TCP  HTTPS on another port
 4500 UDP  IPsec: a VPN through a router
 5000 TCP  Web pages, such as Synology storage and programs in development
 5001 TCP  Synology storage, encrypted
 5060 both SIP: internet phones making calls
 5061 TCP  SIP, encrypted
 5222 TCP  XMPP: chat
 5353 UDP  mDNS: how Apple devices, printers and Chromecasts are found
 5355 UDP  LLMNR: how Windows finds computers by name
 5357 TCP  WSD: Windows talking to printers and scanners
 5432 TCP  PostgreSQL: a database
 5555 TCP  ADB: controlling an Android device. Should not be open
 5601 TCP  Kibana: web pages about data in Elasticsearch
 5666 TCP  NRPE: Nagios watching over a server
 5672 TCP  AMQP: messages between programs, such as RabbitMQ
 5800 TCP  VNC in a web browser
 5900 TCP  VNC: seeing and controlling a screen, also Macs
 5901 TCP  VNC: the first extra screen
 5902 TCP  VNC: the second extra screen
 5903 TCP  VNC: the third extra screen
 5984 TCP  CouchDB: a database
 5985 TCP  WinRM: managing Windows with PowerShell
 5986 TCP  WinRM, encrypted
 6000 TCP  X11: windows of Linux programs on another screen
 6379 TCP  Redis: a fast database, often without a password
 6443 TCP  Kubernetes: managing a cluster of containers
 6667 TCP  IRC: chat
 7000 TCP  Web pages, and AirPlay on Macs
 7001 TCP  WebLogic: Oracle's web server for business programs
 7547 TCP  TR-069: your internet provider managing your router
 8000 TCP  Web pages, often cameras, recorders and programs in development
 8006 TCP  Proxmox: managing virtual machines
 8008 TCP  Web pages, such as Chromecast
 8009 TCP  Chromecast, or a Tomcat web server
 8060 TCP  Roku: media players
 8080 TCP  Web pages on the usual second port, and web proxies
 8081 TCP  Web pages on another port
 8086 TCP  InfluxDB: a database for measurements
 8088 TCP  Web pages on another port
 8123 TCP  Home Assistant: smart home
 8291 TCP  Winbox: managing MikroTik routers
 8443 TCP  Secure web pages on the usual second port
 8554 TCP  RTSP on another port: live video of cameras
 8883 TCP  MQTT, encrypted
 8888 TCP  Web pages on another port, such as Jupyter
 9000 TCP  Web pages, such as Portainer and SonarQube
 9042 TCP  Cassandra: a database
 9090 TCP  Web pages, such as Prometheus and Linux Cockpit
 9091 TCP  Web pages, such as the Transmission download program
 9100 TCP  Printers: takes print jobs directly
 9200 TCP  Elasticsearch: a search database, often without a password
 9389 TCP  Active Directory: managing it with PowerShell
 9443 TCP  Secure web pages on another port, such as Portainer
 9999 TCP  Various programs, such as Abyss Web Server
10000 TCP  Webmin: managing a Linux server in the browser
10050 TCP  Zabbix agent: lets Zabbix watch this computer
10051 TCP  Zabbix server: collects the reports
10250 TCP  Kubernetes: managing the containers of one computer
11211 both Memcached: a fast store without a password. Keep it private
15672 TCP  RabbitMQ: its web page
27017 TCP  MongoDB: a database
32400 TCP  Plex: a media server
37777 TCP  Dahua: cameras and recorders
47001 TCP  WinRM: managing Windows
49152 TCP  Windows gives this one to any service that asks, up from here
49153 TCP  As 49152
49154 TCP  As 49152
51413 TCP  BitTorrent: the Transmission download program
51820 UDP  WireGuard: a VPN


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

A SYN scan asks whether a port is open but never completes the connection. Choose
it under More options, TCP method, or with --technique syn.

You rarely need it. The normal way, Connect, finds the same open ports in nearly
every case and needs nothing extra.

What it needs
  Windows   Npcap, a separate program that sends and receives such packets.
            This program ships without it, because the license of Npcap does
            not let us pass it on with other programs
  Linux     root rights: start the program with sudo. No Npcap

Installing Npcap on Windows
  1  Read the license of Npcap (see below)
  2  Download the installer from https://npcap.com and run it. The choices it
     suggests are fine
  3  Start the scan again. Nothing in this program has to be changed or
     compiled again

If you tick "Restrict Npcap driver's access to Administrators only" in that
installer, this program also has to be started as administrator for SYN scans.

Npcap has its own license. Please review it to see whether you're allowed to use
it, especially at work:

  https://github.com/nmap/npcap/blob/master/LICENSE

Good to know
  It works for IPv4 over Ethernet or Wi-Fi. Other addresses, and this computer
  itself, are checked with Connect.
  It never completes a connection, so it reads no greetings from open ports.


# Command line

Everything the window does also works from a terminal, and both share the same
saved scans, profiles and port lists.

Open a terminal in the folder with the program. In PowerShell, start each line
with .\ as in:

  .\harms-network-scanner-windows-gui-only scan 192.168.1.0/24

The examples below leave out the .\ to stay readable. They use 192.168.1.0/24;
put your own network there. This shows which networks you are on:

  harms-network-scanner-windows-gui-only interfaces
  harms-network-scanner-windows-gui-only find-ipv6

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

# Start over and backups

"Clear settings" on the Settings page forgets your profiles, port lists and
preferences. "Erase all scans" empties the history and its schedules. Each says
what will be lost, asks first, and makes a backup.

The program shows the place of the backup, such as

  C:\Users\You\AppData\Local\harms-network-scanner-windows-gui-only\
    scans-backup-2026-12-27.db

"Backups" on the same page lists them all.

  Restore   puts a backup back. What you have at that moment is replaced, and
            becomes a backup itself, so you can change your mind
  Delete    destroys a backup for good. If nobody may see the old scans again,
            erase them and then delete every backup of them here

A backup from another computer appears in the list when you copy it to the same
folder and its name starts with scans-backup- or settings-backup-.

On the command line, without --yes these only say what would happen:

  harms-network-scanner-windows-gui-only clear settings --yes
  harms-network-scanner-windows-gui-only clear history --yes
  harms-network-scanner-windows-gui-only backup list
  harms-network-scanner-windows-gui-only backup restore scans-backup-2026-12-27.db --yes
  harms-network-scanner-windows-gui-only backup delete scans-backup-2026-12-27.db --yes


# Changing the settings file by hand

The settings, profiles and port lists are in one text file; "Files" says where.
You can change it with any editor while the program is closed. The order of the
settings does not matter, and one mistake never costs you the rest.

  settings check          names every mistake with its line, and what is missing
  settings check --yes    also writes the file anew with the defaults for those

The window looks at the file when it opens, tells you the same, and asks first.
A copy of your file is always kept, such as settings-backup-2026-12-27.json.

A mistake in something harmless, such as a timeout, is replaced by the default.
A mistake in something that decides what is scanned, such as the targets or
"exclude", is different: the default could scan more than you meant. Such a
profile or port list is not used, also not by a schedule, until you correct it.
It stays in the file as you typed it. A line that made no sense at all is kept
under the name "unreadable"; correct it and remove that name.

A scan from the command line or a schedule never stops to ask. It names the
mistakes and goes on with what it can use.


# Files

To keep both files in a folder of your choice, start the program with
--data-dir, and use the same folder each time:

  harms-network-scanner-windows-gui-only --data-dir C:\Scans

Files you make yourself go where you say: the export buttons ask for a place,
and on the command line you type it, as in "show 3 -o csv > C:\Scans\scan.csv".


# Responsible use

This is a tool for looking after networks that you own or have permission to
scan. Written permission is best.

Like most network tools it can also be misused. What makes it useful, finding
every device and every open port, cannot be separated from that. The program
therefore leaves the choice, and the responsibility, to you.

Scanning without permission may be against the law, or against the rules of
your employer or your internet provider. A scan can also set off alarms, get
your address blocked, or upset fragile equipment such as old printers and
industrial controllers.

The program is provided as is, without warranty of any kind, and its authors
are not liable for damage that comes from using it.

You may use, change and share it under the GNU Affero General Public License
(AGPL), version 3 or later. If you pass the program on, or let others use a
changed version over a network, you must also give them its source code under
the same license. The full terms are in the file LICENSE.


# About this program

Every feature is included for everyone. Nothing is locked behind a payment, and
nothing ever will be. If the program saves you time and you would like to say
thanks, donations are welcome, but you never have to. A link for them will
follow here.


# Limits

The window exists on Windows only. On Linux this is a command line program.
An IPv6 network cannot be tried address by address; see "IPv6".
MAC addresses appear for devices on your own segment.
