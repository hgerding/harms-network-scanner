# Harm's Network Scanner: user guide

Scan only networks you own or have written permission to test. See
[1.4 Responsible use].

The sections follow the pages of the program. Click a topic, or search this file
for its number. In the program, this guide is under "Guide". In a terminal,
"harms-network-scanner guide" lists the topics, and "guide 2.2" shows one.

## Contents

- [1 Getting started]
  - [1.1 Start]
  - [1.2 Check the results yourself]
  - [1.3 If you find something strange]
  - [1.4 Responsible use]
- [2 Scan]
  - [2.1 The Scan page]
  - [2.2 Targets]
  - [2.3 Ports]
  - [2.4 Well-known ports]
  - [2.5 IPv6]
  - [2.6 Speed and accuracy]
  - [2.7 SYN scan]
- [3 Results and devices]
  - [3.1 What the results mean]
  - [3.2 Kind of device]
  - [3.3 MAC addresses and makers]
  - [3.4 Going to a device or a port]
  - [3.5 Your own web address for a port]
  - [3.6 The right-click menu]
  - [3.7 Ping and trace route]
  - [3.8 DNS lookup and whois]
  - [3.9 DNS queries: recursive and iterative]
  - [3.10 Wake on LAN]
  - [3.11 The certificate of a port]
  - [3.12 Keep an answer with the scan]
  - [3.13 Sorting]
- [4 When something is missing]
  - [4.1 Why a device does not show up]
  - [4.2 A Mac or Apple computer finds nothing]
  - [4.3 ARP, for devices that hide]
- [5 History]
  - [5.1 The History page]
  - [5.2 Comparing]
  - [5.3 Exporting a scan]
  - [5.4 Send scans by email]
  - [5.5 A password for the file]
  - [5.6 Import scans]
  - [5.7 Scans of clients]
  - [5.8 Make a profile from a scan]
  - [5.9 Clean up old scans]
  - [5.10 Sites]
- [6 Profiles and schedules]
  - [6.1 Using profiles and schedules]
  - [6.2 Command line of a profile]
  - [6.3 Repeating a scan with cron]
- [7 Adapters and settings]
  - [7.1 The Adapters page]
  - [7.2 Languages]
  - [7.3 AI connector]
  - [7.4 Start over and backups]
- [8 Command line and files]
  - [8.1 Commands]
  - [8.2 Files]
  - [8.3 Changing the settings file by hand]
  - [8.4 Format of a file with scans]
- [9 Background]
  - [9.1 How scanning works]
  - [9.2 Limits]
  - [9.3 About this program]


## 1 Getting started

### 1.1 Start

Run the program without arguments, or double-click it, to open the window.
Give it a command to use it from a terminal. --help lists every command.

    harms-network-scanner scan 192.168.1.0/24

You do not have to install the program. The .zip for Windows or a Mac and the
.tar.gz for Linux only need unpacking: start the program in the folder. On
Windows, unpack the zip first ("Extract All…"), and do not start the program
from inside it. To remove it, delete the folder. Your scans and settings stay in
the places that [8.2 Files] lists.

### 1.2 Check the results yourself

The results are a guide, not proof, and they are not always accurate. Check
them yourself before you rely on them, for example before you change a firewall,
unplug a device or report a problem.

  - A device or a port can be missed. A firewall may not answer, a device may be
    asleep, and an answer can get lost on a busy or slow network. See [4.1 Why a
    device does not show up].
  - The service is the usual one for that port number. Another program may be
    using the port.
  - The kind of device is a guess, and the maker comes from the MAC address,
    which can be changed.
  - A scan shows one moment. A minute later the network can look different.

An open port is not a fault by itself, and a scan without findings does not
mean that a network is safe.

### 1.3 If you find something strange

Stay calm. A result is not necessarily dangerous, and there is usually an
ordinary explanation: a new phone, a television, a printer with its own web
page, a program that updates itself, or a guess of this program that is wrong.

Take the time to find out what it is before you act. Do not wipe a computer or
delete data because of a scan. That can destroy something you need, and also
what would have explained the finding.

  - Look at the name, the maker and the kind of device. Then go through what you
    own: televisions, cameras, speakers and lamps are on the network too.
  - Look up the port number and the name of the program that uses it.
  - Compare with an earlier scan to see what changed, and when.
  - Ask the people who use the network, or whoever looks after it.

If you still cannot explain it and it worries you, disconnect the device from
the network and leave it as it is. Then ask somebody who knows about it. At
work, tell the IT or security department first and leave the device to them.

### 1.4 Responsible use

This is a tool for looking after networks that you own or have permission to
scan. Written permission is best.

Like most network tools it can also be misused. What makes it useful, finding
every device and every open port, cannot be separated from that. The program
therefore leaves the choice, and the responsibility, to you.

At work, scanning is usually allowed only for the people whose job it is. In
most company networks everybody else must not do it, even with good intentions.
If it is not your job, ask the IT or security department first, and get the
permission in writing.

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


## 2 Scan

### 2.1 The Scan page

The page opens the way you left it. "Reset" goes back to the defaults, and under
Settings you can choose to start with the defaults every time. Neither touches
your profiles, port lists and saved scans. "Scan again" in the History fills in
the settings of an old scan.

Choosing another adapter under "Send from adapter" always fills in the network
of that adapter as the target, in place of what was there, and its gateway under
Leave out. If the adapter has several addresses, it is the network shown next to
its name. Some VPNs give your computer one address and no network. For a private
address the 256 addresses around it are then filled in, which is a guess, so
check it. An adapter without an IPv4 address leaves the targets as they were.
"My network", below the field, fills in the network of the adapter that is
already chosen.

"Put the earlier targets back" appears right below the field when something was
replaced. Targets you typed come back with the adapter you chose just now, and
the network of another adapter comes back together with that adapter. To scan a
network behind a VPN, choose the VPN first and then type its network. A profile
always loads its own targets.

The box "Before you scan" comes up each time the program opens, until you tick
"Do not show this again" in it. A check mark under Settings brings it back.

Leave out holds addresses that must not be scanned. A new setup has your gateway
here: the router or firewall that connects your network. Some firewalls block a
computer that scans them, and then it loses the internet or the whole network.
To scan the gateway too, empty the field. It stays empty in that setup, and the
profile keeps it that way. It is the gateway of the adapter under "Send from",
and follows when you choose another one. When none of your targets is the
gateway, it goes out of the field, and it comes back when one of them is. What
you typed there yourself stays. The gateway of a network behind another
router is not known; type it yourself. A comparison does not call an address
that was left out missing.

On the command line the gateway is left out too, unless you scan a profile. A
note says so. --include-gateway scans it, and so does naming only its address.
Under Settings you can turn all this off. The field then starts empty, and Tab
fills in the gateway.

When your computer moves to another network while the program is open, the
program notices within a minute, usually within seconds. The new gateway then
takes the place of the old one that was filled in. The targets change too when
they were the network of the adapter, but not in a profile, and "Put the earlier
targets back" undoes it.

### 2.2 Targets

    192.168.1.0/24                  a block
    192.168.1.77/24                 the same block; the whole block is scanned
    192.168.1.0 255.255.255.0       the same, with a netmask
    192.168.1.*                     the same, with a wildcard in the last number
    192.168.1.10-20                 a range in the last number
    192.168.1.250-192.168.2.5       any range
    printer.local                   a name, looked up when the scan starts
    2001:db8::10                    IPv6, one address or a small range; see "IPv6"

Separate several targets with commas, spaces or new lines. An address listed
twice is scanned once. --exclude leaves addresses out, and --targets-file reads
targets from a file.

"describe" (or "scan --describe") shows what would be scanned and sends nothing.

The first and the last address of a network stand for the network itself and for
all of its devices together (broadcast). They are never a device, so on your own
networks the program leaves them out. It goes by the real size of the network,
so with /24 those are .0 and .255, and with other sizes they can be others. The
size of a network behind a router is not known, so there every address is
scanned.

### 2.3 Ports

A port is a numbered door of a device; web pages wait behind 80 and 443, for
example. [2.4 Well-known ports] in this guide says what each number is for.

    -p 22,80,8000-8100     TCP ports
    -p quick               20 ports that are often found open (the default):
                           21-23, 25, 53, 80, 110, 135, 139, 443, 445, 465, 587,
                           993, 995, 3389, 8006 (Proxmox), 8008, 8080, 9100
    -p common              about 130 well-known services
    -p well-known          1 to 1023
    -p web                 usual web ports
    -p all                 1 to 65535
    -p none                only find hosts
    -u 53,161  -u vpn      UDP ports (none by default)

A port list is a name for the ports you are after. The Scan page offers them
under "Ports to look for", for TCP and for UDP. On the command line their names
are:

    quick  popular-50  common  exposed
    web  rdp  remote-access  file-sharing  mail  databases  dns  network-services
    directory  printers  cameras  smart-home  phones  management  vpn  containers
    well-known  all  none

The first line holds mixed lists of ports that people look for most; "exposed"
are services that are often left open by mistake. They were picked by hand and
are not a measured ranking.

Every list works for TCP and for UDP, your own lists too. Some purposes use other
ports over UDP: "Printers" is 515, 631 and 9100 for TCP but 161, 3702 and 5353
for UDP. The program picks the right ones. The other lists use the same numbers.

UDP starts at none, because few services use it and it is slow to scan: a silent
port gives no answer, so the program has to wait. A list such as "Web servers"
can be chosen for UDP, but hardly anything will answer; a note says so first.

Make your own on the Settings page: click the ports you want, type a name and
press "Save list". Or on the command line:

    harms-network-scanner ports save doors -p 80,554,8000-8010
    harms-network-scanner scan 192.168.1.0/24 -p doors
    harms-network-scanner scan 192.168.1.0/24 -p doors -u doors
    harms-network-scanner ports list

The first scan uses the list for TCP, the second for TCP and UDP. If UDP needs
other ports than TCP, enter them under "Other ports for UDP", or with -u. Lists
you made before, with TCP and UDP ports, keep both.

There is also --port-list NAME. It sets TCP, and UDP too when the list has UDP
ports entered for it, as dns, network-services, phones, management and vpn do.
The other lists add no UDP ports that way, even where "ports list" shows some
for UDP. To scan those too, name the list with -u, as in -p printers -u printers,
or choose it under "UDP list" in the window.

Your lists stay when you install a newer version. To use them on another
computer or in version 2, export them to a file and import that:

    harms-network-scanner ports export my-port-lists.json
    harms-network-scanner ports import my-port-lists.json

### 2.4 Well-known ports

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

### 2.5 IPv6

Besides an address such as 192.168.1.20 most devices also have IPv6 addresses.
An IPv6 network is far too big to try every address: that would take longer than
a lifetime. "Find IPv6 devices" on the Scan page asks everybody on your own
network at once instead, and fills in one address of each device that answers.
They take the place of the targets that were there, so only these devices are
scanned; "Put the earlier targets back" undoes that. It takes a few seconds. The
adapter it used is chosen under "Send from", because these addresses need that.

    harms-network-scanner find-ipv6
    harms-network-scanner find-ipv6 -i Wi-Fi

lists all their IPv6 addresses, with the MAC address of each.

It may miss devices. Windows computers, for example, ignore a question that is
sent to everybody unless they have a service that answers it, and some Wi-Fi
networks do not pass it on. Do a second scan of the normal range to be complete.

You can also type an IPv6 address that you know. On your own network the program
asks for it by Neighbor Discovery, which is to IPv6 what ARP is to IPv4: a
device must answer even when its firewall blocks everything else, and the answer
holds its MAC address. Neither travels through a router.

#### One device, several addresses
Addresses with the same MAC address belong to one device. When a scan holds both
kinds, they stand together, and the others say "same device as 192.168.1.20".

#### Addresses that start with fe80
Every IPv6 device has one, but it only means something on one network adapter.
Browsers and most programs cannot open it. Use another address of the device,
such as the IPv4 one it stands with.

### 2.6 Speed and accuracy

    -t 1000    milliseconds to wait for an answer
    -r 1       extra tries when nothing answers
    -c 256     probes at once; lower it if results differ from run to run
    --rate N   at most N probes per second, for slow links and VPNs
    --skip-unknown   do not port-scan silent addresses; faster, but it misses
                     hosts that hide from discovery

### 2.7 SYN scan

A SYN scan asks whether a port is open but never completes the connection. Choose
it under TCP method on the Scan page, or with --technique syn.

You rarely need it. The normal way, Connect, finds the same open ports in nearly
every case and needs nothing extra.

#### What it needs
    Windows   Npcap, a separate program that sends and receives such packets.
              This program ships without it, because the license of Npcap does
              not let us pass it on with other programs
    Linux     root rights: start the program with sudo. No Npcap
    Mac       root rights: start the program in Terminal with sudo. No Npcap
    OpenBSD   root rights: start the program with doas. No Npcap
    FreeBSD   root rights: start the program as root. No Npcap

#### Installing Npcap on Windows
  1. Read the license of Npcap (see below)
  2. Download the installer from https://npcap.com and run it. The choices it
     suggests are fine
  3. Start the scan again. Nothing in this program has to be changed or
     compiled again

If you tick "Restrict Npcap driver's access to Administrators only" in that
installer, this program also has to be started as administrator for SYN scans.

Npcap has its own license. Please review it to see whether you're allowed to use
it, especially at work:

  https://github.com/nmap/npcap/blob/master/LICENSE

#### Good to know
  - It works for IPv4 over Ethernet or Wi-Fi. Other addresses, and this computer
    itself, are checked with Connect.
  - It never completes a connection, so it reads no greetings from open ports.


## 3 Results and devices

### 3.1 What the results mean

#### Hosts
    alive     something answered
    down      on your own network segment, nobody answered ARP
    unknown   no answer, which does not prove that nobody is there

#### Ports
    open      it accepted the connection, or a UDP service replied
    closed    the host is there and refused
    timeout   no answer. For TCP this is usually a firewall. A silent UDP port may
              be open, because most UDP services ignore questions they do not know.

The service name is only the usual use of that port number. The banner is what
the service really said. Text is sent only to plain web ports; other ports are
just listened to.

### 3.2 Kind of device

The results on the Scan page and in History have a column "Kind of device". It is
a best guess at what answered, such as "Printer" or "Windows computer", with the
reason behind it. The program works it out from what the scan already found:

  - what the device says about itself when a port is opened
  - open ports that hardly anything else uses, such as 9100 for a printer
  - its name, such as "DESKTOP-..." or "iPhone"
  - the maker of its network adapter

The first of these that points to one kind decides. Nothing extra is sent. A
guess can be wrong, and the field stays empty when nothing points to one kind.

A scan of more ports gives better guesses. "Popular: common services" in the
list of ports includes those of printers, cameras, phones and storage. A phone
with a random address and no open ports gives nothing to go by.

### 3.3 MAC addresses and makers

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

#### Where the list comes from
IEEE, the organization that hands out these addresses, publishes who got them.
The program comes with a copy. Looking up an address happens on this computer;
your addresses are not sent anywhere.

#### Updating the list
On the Settings page, press "Update list". The program asks first, and then
downloads the newest list. It never does so by itself. The new list is checked
before it replaces the old one.

The box above the button shows the addresses it downloads from. If IEEE ever
moves its files, change the addresses there, one on each line, and press "Save
addresses". "Back to the default addresses" undoes that. They have to begin with
https://, and "makers update" on the command line uses them too.

Without internet, download these files on another computer and read them
with "makers import". What a file does not mention stays as it was.

  - https://standards-oui.ieee.org/oui/oui.csv
  - https://standards-oui.ieee.org/oui28/mam.csv
  - https://standards-oui.ieee.org/oui36/oui36.csv
  - https://standards-oui.ieee.org/iab/iab.csv

On the command line:

    harms-network-scanner makers show
    harms-network-scanner makers show b8:27:eb:12:34:56
    harms-network-scanner makers update
    harms-network-scanner makers import oui.csv mam.csv oui36.csv iab.csv

### 3.4 Going to a device or a port

Click an address or a port in the results. The program says what that port is
for and offers what fits. It never goes anywhere without your click.

    Web pages         your own browser
    SSH, Telnet       PuTTY when it is installed, or else the program of Windows
    Remote Desktop    the program of Windows
    Shared folders    File Explorer
    FTP               FileZilla or WinSCP when installed, or else File Explorer
    VNC               TightVNC, RealVNC, UltraVNC or TigerVNC, when installed
    DNS               this program asks it for google.com

That is how it goes on Windows. A Mac computer opens web pages, SSH in Terminal,
shared folders in Finder and VNC in Screen Sharing. On Linux and OpenBSD the
program opens web pages; for the rest, copy the address. DNS works everywhere.

For DNS (port 53) the program asks that server for the address of google.com and
says whether it answers. A server without internet access may answer with an
error, and that still shows that it is alive. Below that stands what nslookup
says, or dig on Linux.

What the port said in the scan counts more than its number, so an SSH server on
port 4022 opens with SSH. For a service without such a program, such as a
database or a printer, you can copy the address. For a port nobody knows you can
try the browser.

Windows has a Telnet program, but it is turned off. To turn it on: open Start,
type "Turn Windows features on or off", tick "Telnet Client" and press OK.
Telnet and FTP send passwords unprotected, so others on the network could read
them. Use SSH where the device allows it.

### 3.5 Your own web address for a port

You can choose your own web address for a port, such as the page of a
program that you use there. Click the port and then "Own address…", or go to
"Own addresses for ports" under Settings. {address} and {port} stand for those
of the device:

  - https://{address}:{port}/
  - https://{address}/admin

Your address then comes first in the box, on every device with that port open.
The usual way stays below it, and ports without an address of your own open as
before. Only addresses that begin with http:// or https:// work, because others
could start a program.

### 3.6 The right-click menu

Right-click an address or a port in the results, on the Scan page or in History.
A menu opens, and a choice there does its work at once. A normal click opens a
box with the same choices and more about the device.

#### On the address of a device

    Ping              does it answer, and how fast
    Trace route       which routers are on the way to it
    DNS lookup        which name belongs to the address
    Whois             who registered the domain that its name belongs to
    Wake on LAN       turns the device on, when that is turned on in it
    Copy address      for another program
    More…             opens the whole box

#### On a port

    Open …            the browser or the program that fits the port, such as SSH
                      or Remote Desktop
    Certificate       is it still valid, and who issued it
    Recursive query   only on port 53: does this DNS server find google.com
    Iterative query   only on port 53: what does this DNS server know itself
    Copy address and port
    More…             opens the whole box

The menu only shows what is possible. Whois needs a name that belongs to a
domain, Wake on LAN needs the MAC address, and "Certificate" is there for ports
that could have one. More about each of them:

  - [3.7 Ping and trace route]
  - [3.8 DNS lookup and whois]
  - [3.9 DNS queries: recursive and iterative]
  - [3.10 Wake on LAN]
  - [3.11 The certificate of a port]

### 3.7 Ping and trace route

Click the address of a device in the results and choose "Ping" or "Trace route",
or right-click the address. Ping tells whether the device answers, and how fast.
Trace route shows which routers are on the way to it.

The answer shows in the same box. "Stop" ends a question that takes too long; a
trace route can take a few minutes when routers stay silent. Many devices, and
Windows itself, do not answer a ping although they are on.

The program starts ping, tracert and nslookup of Windows for this. A Mac has
ping, traceroute and nslookup. Linux uses ping, traceroute or tracepath, and dig
or nslookup, and you may have to install those. Whois needs nothing. For special
options, use those programs yourself in a command prompt.

### 3.8 DNS lookup and whois

Click the address of a device in the results, or right-click it. "DNS lookup"
tells which name belongs to the address. "Whois" tells who registered the domain
that the name belongs to.

Whois is only there when the name of the device belongs to a domain, such as
example.com. An address has no such owner here, and neither has a name that only
exists on your own network, such as nas.local. Whois sends the domain to IANA
and to the registry of that ending, over the internet. Some registries have
closed their whois service; the program then says so and shows the web page of
ICANN.

### 3.9 DNS queries: recursive and iterative

Click port 53 of a device, or right-click it, to check whether its DNS server
works. You can ask it in two ways:

    Recursive query   find google.com for me, also on the internet
    Iterative query   tell me only what you know already

An iterative query needs a domain that this server looks after itself, such as
the domain of your office. It does not necessarily work for other domains: the
server can then refuse, name other servers, or answer from its memory.

The answer also says whether the server offers recursion to this computer. A DNS
server of your own network should. One that answers everybody on the internet
should not, because others can abuse it. A server can treat your network
differently from the internet, so this check does not show what strangers get.

### 3.10 Wake on LAN

This turns on a device that is off. Click its address in the results and choose
"Wake on LAN", or right-click the address.

Wake on LAN needs the MAC address, which a scan finds on your own network, so it
is not there for other devices. The device has to be on the network that you are
on now. In the device it has to be turned on first, usually in the BIOS and in
the settings of the network adapter, and with Wi-Fi it mostly does not work. A
device that is off is not in a new scan: open an older one in History. Nothing
says whether it worked, so ping the device after a minute.

### 3.11 The certificate of a port

Click a port, or use the right mouse button on it, and choose "Certificate". It
shows until when the certificate is valid, who issued it, who it is made out to,
and all names and addresses that it is for. Above that stands what is wrong with
it: expired or about to, made by the device itself, made out to another name, or
too weak. On your own network that is often the case, and the certificate is
shown all the same.

The choice is there for web pages with https, Remote Desktop, secure email and
every port that could have one. A port that does not use TLS says so. The
program only reads the certificate. It does not check whether your computer
trusts the issuer, and it sends nothing else to the device.

A device that only speaks TLS 1.3 hides its certificate from this program. Most
devices still speak TLS 1.2 too. When a server has more than one website, you
see the certificate for the name in the results.

### 3.12 Keep an answer with the scan

The box with an answer, such as that of a ping or a DNS lookup, has the button
"Keep with the scan". The answer is then in History, when you open that scan,
under "Kept checks". It goes along when you send the scan to somebody, and is in
the JSON of "Export as…". The other exports do not have it. Nothing can be added
to a scan of a client, because where you are now the same address can be another
device.

### 3.13 Sorting

Click a heading to sort a table, and again to turn it around. Opening the
program again undoes sorting and searching.


## 4 When something is missing

### 4.1 Why a device does not show up

Only devices that answered are listed. A missing one did not answer, or the
program did not ask it or does not show it. These are the usual reasons.

#### The device itself
  - It is turned off, unplugged or still starting. Turn it on and scan again.
  - It is asleep. Phones, tablets, laptops and devices with a battery often stop
    answering to save power. Wake it up and scan again.
  - Its Wi-Fi is off, or it is out of range or on another Wi-Fi network.
  - A bad cable, a wrong Wi-Fi password or a wrong address keeps it off the
    network. See if the device itself can reach the network.
  - It allows only a few connections or is too busy to answer. Scan again later.

#### The address
  - Its address is not in the range you scan. Look the address up on the device,
    or in the list of devices that most routers have.
  - The router gave it a new address. Scan the whole network, not one address.
  - Two devices use the same address. Then only one of them shows, or they take
    turns. Give one of them another address.
  - It has only an IPv6 address. Use "Find IPv6 devices"; see [2.5 IPv6].

#### The network
  - It is on another network: a guest Wi-Fi, a separate network for cameras or
    phones (a VLAN), or a second router. Add that network to the targets, or run
    the program on a computer in that network.
  - The Wi-Fi keeps its devices apart, as guest networks usually do. The setting
    in the router is often called "client isolation" or "AP isolation".
  - The scan leaves through the wrong adapter, such as a VPN or a virtual one.
    Choose the right one in "Send from" under More options, or turn off the VPN.
  - The network is slow or loses answers, as weak Wi-Fi does. Raise the timeout
    and the retries, and lower "Probes at once"; see [2.6 Speed and accuracy].

#### A firewall
  - The device ignores questions. On your own network ARP finds it anyway; see
    [4.3 ARP, for devices that hide]. Behind a router or a VPN there is no ARP, and
    the device shows only if it answers ping or has a port that answers. Scan
    more ports there, and leave "Port-scan silent addresses too" on.
  - A firewall between you and the device blocks the scan. Some also block your
    computer for a while once they notice a scan.
  - Security software on your own computer can stop the scan too.
  - macOS asks if the program may find devices on your local network. Without
    that permission every device there stays silent. See [4.2 A Mac or Apple
    computer finds nothing].

#### The settings of this program
  - The address is in "Leave out". Your gateway, which is your router or
    firewall, is there from the start. See [2.1 The Scan page].
  - "Only show devices with open ports" is on. It says how many it hides. A device
    without open ports among those you scanned is still there.
  - There is still something in the search box above the results.
  - "Find hosts" is set to "ARP only" or "TCP only", which finds fewer devices
    than "Automatically". ARP alone finds nothing behind a router.
  - "Port-scan silent addresses too" is off, so a silent address gets no second
    chance.
  - The scan was stopped before it was finished.

To find out which it is, scan only that address with "Port-scan silent addresses
too" on, and look for the device in the list of your router. If other devices
answer and this one does not, the cause is most likely the device or its
address. If nothing answers, look at the network and the adapter first.

### 4.2 A Mac or Apple computer finds nothing

Since version 15, macOS asks at the first scan if the program may find devices
on your local network. Without that permission every device seems to be missing.
To allow it:

  1. Choose the Apple menu, "System Settings", and click "Privacy & Security" in
     the sidebar. You may need to scroll down.
  2. Click "Local Network".
  3. Turn on "Harm's Network Scanner".
  4. Quit the program, open it again and start the scan again.

If the program is not in that list, start a scan first, and choose "Allow" when
the computer asks.

### 4.3 ARP, for devices that hide

On your own network every device must answer the question "who has this
address?", called ARP, even when its firewall blocks ping and every port. The
normal way to find hosts uses it already, together with ping and a few ports.
Such a device shows as alive, with its MAC address. It is asked again in every
scan, so a device that was just unplugged does not count as present.

A Mac computer believes an answer for up to three minutes before it asks again,
so a device that was unplugged just before the scan can still show as alive
there. OpenBSD and FreeBSD do not ask again for 20 minutes. A device that
answered ARP before the scan and is silent now is therefore shown as unknown
there, with its MAC address.

macOS asks you whether the program may find devices on your local network. If
you do not allow it, every device there is unknown. You can change that in
System Settings under Privacy & Security, Local Network. Started from Terminal,
the program needs no permission.

    scan 192.168.1.0/24 -p none --discovery arp

uses ARP alone and makes a quick list of what is plugged in. In the window it is
"Find hosts: ARP only" under More options.

ARP does not travel through a router. For any other range, such as a branch
office or a network behind a VPN, it finds nothing and MAC addresses cannot be
seen. The program warns about that. To use ARP there, run the program on a
computer in that network.


## 5 History

### 5.1 The History page

Every scan is saved by itself, also one that was stopped halfway or started by a
schedule. The page "History" lists them, with the newest first. Search by name,
site, target or date.

  - "Open" shows the devices and ports that the scan found. "Settings used" says
    how it was done.
  - "What changed?" in an open scan compares it with the scan before it. To
    compare two others, tick both in the list and press "Compare the two". See
    [5.2 Comparing].
  - "Scan again…" fills in the same settings on the Scan page, and "Make
    profile…" keeps them under a name; see [5.8 Make a profile from a scan].
  - "Export as…" saves the scan for another program; see [5.3 Exporting a scan].
  - "Send scans…" sends scans to somebody; see [5.4 Send scans by email].
  - "Clients" at the top imports scans that somebody sent you, and shows them;
    see [5.6 Import scans].
  - "Kept checks" below the devices has the answers of ping and other questions
    that you kept; see [3.12 Keep an answer with the scan].
  - "Delete" removes one scan, and "Clean up…" all from before a day; see
    [5.9 Clean up old scans].

On the command line, "history" lists the scans with their numbers, and "show 12"
shows number 12.

### 5.2 Comparing

Only ports that both scans really probed are compared, so scanning more ports
does not produce false "new" ports. Differences in settings are listed first.

Many services send a text when a program connects, such as the greeting of an
FTP server, and some put the time or a counter in it. Another text alone is
therefore not listed as a change; the comparison only says how many there were.
Tick "Also show changed texts of services" to see them, or add --texts on the
command line. A new version of a program can show there too.

Always listed are ports that open or close, devices that come or go, and a port
where another kind of service answers than before.

### 5.3 Exporting a scan

Open a scan in History and choose "Export as…". The file goes to your Downloads
folder. An earlier export of the same scan is never replaced; the new file gets
a number. The number in brackets is the version of the other program that the
file was made for.

  - Excel: devices, open ports and the settings on three pages, with filters.
    LibreOffice and other programs open it too.
  - PDF and Web page: a report to print or send. The web page is one file that
    loads nothing from elsewhere.
  - Markdown: the same report as a table for notes and wikis.
  - CSV and JSON: for spreadsheets and scripts. JSON has everything.
  - List of addresses: one address on each line.
  - Nmap XML: for the many programs that read the results of Nmap.
  - NetBox: three files, to import in this order. "IP addresses" and "devices"
    go to the pages with those names, and "services" to IPAM, Application
    Services. NetBox wants a site, role, manufacturer and device type for each
    device. A scan cannot know those, so the program asks for them, and they
    have to exist in your NetBox. If your scan was of a block such as
    192.168.1.0/24, the addresses get its /24, otherwise /32.
  - Zabbix: import it under Data collection, Hosts. The hosts come in a group of
    their own, without templates; add those afterwards. For devices that answer
    to SNMP it uses the macro {$SNMP_COMMUNITY}, which you set in Zabbix.
  - Ansible: an inventory, with the groups with_ssh, with_winrm and with_web for
    the devices where those ports are open.

Look at a file before you import it. The kind of device is a guess, and a device
with an unusual name goes by its address in the last three. Names and greetings
come from the devices themselves, so every format keeps them from running as a
formula, a script or a template.

On the command line, -o chooses the format and --save the file. "show --help"
has the words for all formats:

    harms-network-scanner show 12 -o xlsx --save office.xlsx
    harms-network-scanner show 12 -o netbox-devices --save devices.csv \
      --netbox-site Main --netbox-role Server \
      --netbox-manufacturer Generic --netbox-type Unknown

### 5.4 Send scans by email

Somebody else with this program can import your scans; see [5.6 Import scans].

To send scans:

  1. Open History and choose "Send scans…". To send only a few, tick them first.
     For one scan, open it and choose "Export as…", "Send the scan…".
  2. Type who you are and why you send it. You can leave both empty. The program
     remembers them for the next time, but never the password.
  3. Choose "Open an email with the scans". In eM Client, Thunderbird and the
     classic Outlook, a new email opens with the file in it.
  4. Fill in the address and send it.

This works when one of those is the program that Windows or Linux uses for
email. With any other, the new Outlook among them, and on a Mac, the email opens
without the file, and so does the folder with the file. Drag it into the email,
or add it with the paper clip. It is a small ZIP file in your Downloads folder.
Anybody who has it can read which devices and open ports a network has, so send
it only to somebody you trust.

    harms-network-scanner export-history scans.zip --sender "Main office"
    harms-network-scanner export-history scans.zip --scan 12 --scan 15

### 5.5 A password for the file

To keep others out, tick "Encrypt the file with a password" when you send scans.
The name and the note are encrypted too, and the program asks the other side for
the password. Tell it by phone or in a message, not in the same email. Nobody can
open the file without it, also not the makers of this program, so write it down
if you need the file later. Without the tick the file is not encrypted.

    harms-network-scanner export-history scans.zip --password-file -

### 5.6 Import scans

When somebody sends you scans, you keep them under the name of a client, apart
from your own.

To import scans, drag the file onto the window, or open History, choose
"Clients" at the top, and choose the file there. You do not have to unpack it.
The program shows the name and the note of the sender. Keep them, change them,
or type the name of a client you already have. When the name is taken, the
program asks whether it is the same client, so two clients that both call
themselves "default" stay apart. Scans that the client has already are not added
again, so a client can send the whole history every time.

On Windows you can drag the attachment straight out of the open email onto the
window. When your email program does not allow that, save the attachment first.

A file is checked before anything is saved. One that is damaged, too large or
not from this program is refused. It also has the number of its format, so the
program can say when one side needs a newer version. Programs that use the AI
connector never see the scans of clients.

    harms-network-scanner clients import scans.zip --client "Client X"
    harms-network-scanner clients import scans.zip --client "Client X" --add

### 5.7 Scans of clients

Somebody with this program can send you scans, and you keep them under the name
of a client, apart from your own.

"This computer" and "Clients" at the top of History switch between your own
scans and those of clients. Open a client to see the scans and the notes, which
you can change. Two scans of the same client can be compared. The search finds a
client in a long list.

The addresses of a client are those of another network. Where you are now, the
same address can be another device.

    harms-network-scanner clients history "Client X"

### 5.8 Make a profile from a scan

"Make profile…" in a scan turns its settings into a profile, for example to scan
the same network yourself when you are there. Nothing is scanned until you start
it. In a scan of a client the adapter of the other computer is not used. When
the addresses are on the network of one of your adapters, that one is suggested,
and otherwise the one with the gateway. You can choose another, and the
addresses stay as they are.

    harms-network-scanner profile from-scan "Client X office" 31

### 5.9 Clean up old scans

In History, "Clean up…" deletes your own scans from before a day that you choose.
A backup is made first.

For a client, delete the client with all scans, or open the client and choose
"Clean up…" to delete the scans from before a day. Both make a backup, which
still holds the scans. Delete it under Settings if nobody may see them again.

    harms-network-scanner clients remove "Client X" --before 2026-01-31 --yes

### 5.10 Sites

Private ranges repeat: 192.168.1.0/24 at one client is not the one at home. Give
scans a --site label and their histories stay apart.

A site says where a network is, a client says whose program made the scans. You
give your own scans a site; scans that you import stand under a client and keep
the site the client gave them, so one client can have several sites. A profile
made from a client's scan gets the client's name as its site, unless it had one.


## 6 Profiles and schedules

### 6.1 Using profiles and schedules

A profile keeps all settings of a scan under a name: the targets, the ports, what
is left out, and so on. Set up the scan on the Scan page, type a name under
"Profile" and save it. After that you can choose it there, or press "Load" on
the page "Profiles and schedules". A change on the Scan page only goes into the
profile when you press "Save".

A schedule repeats the scan of a profile. On the page "Profiles and schedules",
choose the profile, type the hours between scans and press "Add schedule". The
first scan starts right away. The results are in History like all others.
"Pause" stops it until you press "Resume".

Schedules only run while the window is open, or while "schedule run" runs in a
terminal. Turns that were missed are skipped. To repeat a scan while the window
is closed, see [6.2 Command line of a profile].

    harms-network-scanner profile save office 192.168.1.0/24 -p common
    harms-network-scanner scan --profile office
    harms-network-scanner schedule add office --every 24h

### 6.2 Command line of a profile

"Command line" beside a profile, on the page "Profiles and schedules", shows
what to type to scan it without the window, with a button to copy it. The first
line has every setting written out, so you can change any of them. The second
uses the profile by name, and so follows what you change in the profile later.
The same button beside a schedule shows how to repeat the scan while the window
is closed:

  - On Windows: open PowerShell, paste the line and press Enter. That makes a
    task with the name "Harms Network Scanner" and the name of the profile. A
    black window shows while it scans. To stop it, open Task Scheduler in
    Windows and delete the task.
  - Elsewhere: type "crontab -e" in a terminal and add the line.
  - On another computer: the last line has all settings written out, so the
    profile is not needed there. The adapter is left out, because adapters have
    other names there. The results stay on that computer.

Pause the schedule in the window once something else repeats it, or it runs
twice. If you move the program or give the profile another name, copy the line
again.

### 6.3 Repeating a scan with cron

On Linux, BSD and macOS, cron can repeat a scan while the window is closed. Its
list of lines is called the crontab. This program and its packages never change
the crontab. Only you add or remove lines there:

  1. On the page "Profiles and schedules", choose "Command line" beside the
     schedule and copy the line for cron.
  2. Open a terminal and type "crontab -e". Do this with your own account and
     without sudo, because another account has other profiles and another
     History.
  3. Paste the line below the others, save, and close the editor.
  4. Pause the schedule in the window, or it runs twice.

To stop it, type "crontab -e" again and remove the line. This shows the lines
that you have:

    crontab -l | grep harms-network-scanner

A line for this computer contains the place of the program. The packages for
Linux put it in /usr/bin. If it was somewhere else before, such as in
/usr/local/bin, copy the line again or change the place in it. Otherwise the
scan no longer runs, and the window does not tell you.


## 7 Adapters and settings

### 7.1 The Adapters page

An adapter connects your computer to a network: a cable, Wi-Fi, a VPN or a
virtual one. The page "Adapters" lists them with their addresses, the size of
their network and their gateway. "Default route" marks the one that leads to
the internet.

"Scan this network" goes to the Scan page and fills in the network of that
adapter. "Refresh" looks again, for example after you connected a VPN. The notes
below the list say what is possible on this computer, such as SYN scans.

    harms-network-scanner interfaces

shows the same in a terminal.

### 7.2 Languages

The globe at the top right of the window is the menu for the language. It stays
in the same place on every page, each language has its own name in it, and English
is always the first one. The window remembers your choice.

Most translations were made by AI. They need people who speak the language to say
which words are right. Please tell us what could be better, also when it is only
one word. The button above this page opens the place for it:

  https://github.com/hgerding/harms-network-scanner/issues

A message says so once for each language, in that language and in English. It
stays until you close it.

The command line, the files with results and the names of your own profiles and
lists stay as they are.

#### Adding a language, step by step
You need a text editor, such as Notepad, and do not have to be a programmer. The
example here is Spanish. Its code is es, so its files begin with es.

    es.txt               the words of the window: menus, buttons and messages
    es.guide.txt         this guide in Spanish. It can wait: without it, the
                         English guide shows
    template.txt         the English texts, to copy for es.txt
    template.guide.txt   the English guide, to copy for es.guide.txt

The program looks in one folder for text files that are named after a language,
and each one becomes a language in the menu. Nothing has to be compiled.

 1. Open Settings and go to "Languages". Press "Save the templates", and then
    "Open the folder".
 2. Copy template.txt in that folder: click it once and press Ctrl+C and Ctrl+V
    (on a Mac computer Command+C and Command+V). Rename the copy to es.txt. If
    you do not see ".txt" at the end of the other names, your computer hides it:
    then type only es.
 3. Open es.txt. Below the explanation at the top, fill in these two lines:

        Language: Español
        Checked by a person: yes

    The first is the name in the menu. Put "no" on the second if nobody who
    speaks the language has read the words. The window then says so.
 4. Translate. Each text has an empty line below it, and your words go there.
    This is what you find:

        # At most 12 letters.
        = History

    And this is what you make of it:

        # At most 12 letters.
        = History
        Historial

    Leave the lines with # and = as they are. Words in braces are filled in by
    the program. Copy them exactly, but you may move them:

        = {done} of {all} texts are translated.
        {done} de {all} textos están traducidos.

    You can do a few now and the rest later. What is not there yet is English.
 5. Save the file as plain text. If the editor asks for an encoding, choose
    UTF-8. Notepad on Windows 10 and 11 does that by itself.
 6. Press "Check languages" under Settings, and choose Español in the menu at
    the top right. The program does not have to start again. Settings says how
    many texts are translated and which lines need another look. Do this step
    again each time you have saved the file.
 7. For the guide, copy template.guide.txt and name it es.guide.txt. Leave the
    lines that begin with === as they are, and translate the title and the text
    below them. Delete the pages that you do not translate.
 8. Share it, so that it can come with the next version. Open the page below,
    press "New issue", write "Spanish translation" as the title, and drag both
    files into the text field. You need a free GitHub account for it.

      https://github.com/hgerding/harms-network-scanner/issues

Codes of other languages: it is Italian, pl Polish, sv Swedish, uk Ukrainian,
ja Japanese, and pt-BR the Portuguese of Brazil. To find another one, search the
internet for "ISO 639 language codes".

#### If your language is not in the menu
  - The name must be the code and then .txt. Not es.txt.txt, es.docx or
    es.guide.txt alone. Settings shows names that are not used.
  - The file must be in the folder that Settings shows, not in one inside it.
  - It must be plain text and smaller than 1 MB, so not a Word document.
  - Press "Check languages" again.

#### The folder
    Windows   %LOCALAPPDATA%\harms-network-scanner\data\languages
    Linux     ~/.local/share/harms-network-scanner/languages
    Mac       ~/Library/Application Support/harms-network-scanner/languages

#### Better words for a language that is already there
Make a file with its code, such as de.txt for German, with only the texts that
you want to change: the line with = and your words below it. They take the place
of the ones in the program. The codes are fr, de, nl and zh-Hans.

#### How long a text can be
The guide can be as long as you want. Menus, buttons and headings can not: they
have a fixed place, so that the window looks the same in every language. The
template says how many letters fit.

#### What the program does with a mistake
Only what is known to be good is used. One bad text is left out and shows in
English, and the rest of the file still works. This is left out:

  - A text or a page that this program does not have, or that comes twice
  - A text with a control character or a hidden character, or one that turns the
    direction of other text around. Persian, Hindi and Arabic work as usual
  - A text without words, with web code, or with a link that English lacks
  - A text with other words in braces than the English one
  - In this guide, the whole page that one of these is in

A menu or button that is too long is cut off where its place ends. A file that
is not UTF-8 text, or is larger than 1 MB, is not used at all.

"Check languages" under Settings has one line for each of your files. Click it
to see which lines are left out, and why. The command line can do the same:

    languages check             one line for each file
    languages check --details   also each line that is left out

A language file is only shown as plain text, whoever made it: it cannot run
anything or change a setting.

#### Chinese on Linux and OpenBSD
Windows and Mac can show it from the start. If you see empty boxes elsewhere,
install a font for it: fonts-noto-cjk on Debian and Ubuntu,
google-noto-sans-cjk-fonts on Fedora, noto-cjk on OpenBSD.

### 7.3 AI connector

With this, an AI program on your computer can start scans and read the results.
You can ask it, for example, "scan my network and tell me what is new". It uses
the Model Context Protocol (MCP), over standard input and output. Nothing
listens on the network.

WARNING: this can be badly abused if it is used improperly. An AI can make
mistakes. It can also be tricked: a device on your network can have a name or a
greeting that was written to mislead an AI. Because of that risk the connector
is off, and it only works once you turn it on yourself in Settings. An update or
a restored backup never turns it on.

#### What the AI can do
  - Scan the networks that you approved, up to 65,536 addresses at once.
  - Follow and stop its own scan.
  - List, read and compare saved scans, but only those of approved networks.

#### What the AI can never do through the connector
  - Add a network. This is on purpose and will not change, because it could be
    abused too badly. Only you can approve networks.
  - Change any other setting, such as this switch or "Only networks that I
    approve".
  - Delete a scan.
  - Scan the gateway, or scan by name. It has to give addresses.

These limits are in the scanner, not in the AI, so an AI that is tricked cannot
talk its way around them. If you turn the connector off, or take a network away,
a running scan of the AI stops within seconds.

They hold for the connector only. An AI program that may also run commands or
change files on your computer could start this program by itself or change its
settings file. Think twice before you give an AI program that access.

"Only networks that I approve" is on by default. If you take the check mark
away, the AI can scan every address that your computer reaches, also on the
internet, and read all your saved scans. You answer for that. Scanning without
permission can be against the law.

If the AI runs at a company and not on your own computer, the results go to that
company: addresses, names, makers and open ports. Do not approve the network of
a client before they agree to that.

#### Set it up
  1. In Settings, under "AI connector (MCP)", approve your network. There is a
     button for the network of your adapter.
  2. Turn on "Let an AI program use the scanner".
  3. Open "Connect an AI program" there and copy the text. It looks like this:

    {
      "mcpServers": {
        "harms-network-scanner": {
          "command": "C:\\Tools\\harms-network-scanner.exe",
          "args": ["connector", "run"]
        }
      }
    }

  4. Put it into the MCP settings of the AI program. Many have a page or a file
     for MCP servers; its own help says where. If other entries are there
     already, add only the part with the name of this program.
  5. Start the AI program again, and ask it which networks it may scan.

Scans of the AI are in History like all others. "Settings used" says there that
an AI program started them. On the command line:

    harms-network-scanner connector status
    harms-network-scanner connector on
    harms-network-scanner connector approve 192.168.1.0/24
    harms-network-scanner connector remove 192.168.1.0/24
    harms-network-scanner connector off

"on" and "approve" ask you first, and only work when you type them yourself in a
terminal.

### 7.4 Start over and backups

"Clear settings" on the Settings page forgets your profiles, port lists and
preferences. "Erase all scans" empties your own history and its schedules; the
scans of clients stay. Each says what will be lost, asks first, and makes a
backup. The program shows where it
is, and the page lists all backups.

    Restore   puts a backup back. What you have at that moment is replaced, and
              becomes a backup itself, so you can change your mind
    Delete    destroys a backup for good. If nobody may see the old scans again,
              erase them and then delete every backup of them here

To delete only old scans, choose "Clean up…" in History and the day to keep
scans from. That makes a backup too. Every backup also holds the scans of
clients, and restoring one brings those back the way they were then.

A backup from another computer appears in the list when you copy it to the same
folder and its name starts with scans-backup- or config-backup-.

On the command line, without --yes these only say what would happen:

    harms-network-scanner clear settings --yes
    harms-network-scanner clear history --yes
    harms-network-scanner clear history --before 2026-01-31 --yes
    harms-network-scanner backup list
    harms-network-scanner backup restore scans-backup-2026-12-27.db --yes
    harms-network-scanner backup delete scans-backup-2026-12-27.db --yes


## 8 Command line and files

### 8.1 Commands

    scan TARGETS          scan and save; add --diff to see what changed
    describe TARGETS      show what a scan would do
    interfaces            network adapters, and what is possible on this computer
    find-ipv6             the IPv6 devices on the local network
    history               saved scans
    show [ID]             one saved scan
    diff [ID]             changes since the previous scan of the same target
    diff ID --since ID    changes between any two scans
    delete ID             delete a saved scan
    export-history FILE   one file with your scans, for somebody else
    clients list          scans others sent you (also: import, history, notes,
                          set-note, rename, remove)
    profile save NAME     save scan options under a name (also: list,
                          remove, and from-scan NAME ID for those of a saved scan)
    ports list            port lists (also: save, remove, export, import)
    makers show           who made a network adapter (also: update, import)
    scan --port-list NAME use one of them
    scan --profile NAME   use them again; other options given still win
    schedule add NAME --every 6h
    schedule run          run schedules as they come due
    schedule run --once   run what is due and stop, for Windows Task Scheduler
    connector status      what an AI program may do (also: on, off, approve, remove)
    guide [TOPIC]         this guide, or one topic of it, such as: guide 2.2

-o changes the output of scan and show, for example to json, csv or pdf; see
[5.3 Exporting a scan]. Most lists offer json.
Results go to stdout and messages to stderr, so this works:

    harms-network-scanner scan 192.168.1.0/24 -q -o json | jq .

Ctrl-C stops a scan and keeps what it found. A second Ctrl-C quits at once.
Exit codes: 0 done, 1 failed, 2 wrong usage, 130 stopped.

### 8.2 Files

    Windows   settings  %APPDATA%\harms-network-scanner\config\config.toml
              history   %LOCALAPPDATA%\harms-network-scanner\data\scans.db
    Linux     settings  ~/.config/harms-network-scanner/config.toml
              history   ~/.local/share/harms-network-scanner/scans.db
    OpenBSD   the same as Linux, also on FreeBSD
    Mac       both      ~/Library/Application Support/harms-network-scanner/

--data-dir FOLDER keeps both in one folder instead.

### 8.3 Changing the settings file by hand

The settings, profiles and port lists are in one text file; [8.2 Files] says where.
You can change it with any editor while the program is closed. The order of the
settings does not matter, and one mistake never costs you the rest.

    settings check          names every mistake with its line, and what is missing
    settings check --yes    also writes the file anew with the defaults for those

The window looks at the file when it opens, tells you the same, and asks first.
A copy of your file is always kept, such as config-backup-2026-12-27.toml.

A mistake in something harmless, such as a timeout, is replaced by the default.
A mistake in something that decides what is scanned, such as the targets or
"exclude", is different: the default could scan more than you meant. Such a
profile or port list is not used, also not by a schedule, until you correct it.
It stays in the file as you typed it. A line that made no sense at all is kept
under the name "unreadable"; correct it and remove that name.

A scan from the command line or a schedule never stops to ask. It names the
mistakes and goes on with what it can use.

### 8.4 Format of a file with scans

For people who write programs. The file from "Send scans…" is a ZIP with one
JSON file in it, which almost every programming language can read. Each scan in
it looks the same as in the JSON of "Export as…". There is no official standard
for the results of scans. Nmap XML comes closest and many programs read it, so
use that export for other tools. It has no place for the note and the settings.

    {
      "kind": "harms-network-scanner-history",
      "format": 1,
      "program": "0.11.110",
      "exported_at": "2027-01-01T09:00:00Z",
      "sender": "Main office",
      "note": "Wi-Fi is slow",
      "items": [ {
        "kind": "scan",
        "name": "Office", "site": "", "targets": "192.168.1.0/24",
        "started_at": "...", "finished_at": "...",
        "status": "complete", "trigger": "window",
        "snapshot": { "settings": { ... }, "tcp_ports": "22,80", ... },
        "results": [ {
          "ip": "192.168.1.5", "hostname": "nas", "liveness": "alive",
          "reason": "...", "latency_ms": 1.5, "mac": "00:11:22:aa:bb:cc",
          "complete": true,
          "ports": [ { "proto": "tcp", "start": 80, "end": 80,
            "state": "open", "service": "http", "banner": "nginx" } ]
        } ]
      } ]
    }

"liveness" is alive, down or unknown. "state" is open, closed or timeout.
Neighbouring ports that are not open and have the same state share one entry,
from "start" to "end". "format" goes up only when older versions could not read
the file any more. New fields can appear without that, so ignore the ones you do
not know. Names and banners come from the devices: treat them as text from a
stranger.

Each item says in "kind" what it is. For now there are only scans. Another kind
can come later without a new "format". Leave out items of a kind you do not
know, say so, and use the rest. This program does the same.

A scan can have "checks": what somebody asked about its devices and kept. Their
"kind" is "ping", "traceroute", "dns" or "whois". Each is about one "target": a
single address or name, never a range or a list, and for "whois" a domain name
such as example.com. Otherwise the file is refused.

    "checks": [ {
      "kind": "dns", "target": "google.com", "server": "192.168.1.1",
      "at": "2027-01-01T09:00:00Z",
      "summary": "...", "text": "..."
    } ]

"server" is only there when a DNS server was asked whether it works, and
"summary" when the program could say what the answer means. "text" is what the
program of the computer said, in the language of that computer.

A file with a password has "encrypted" instead of everything from "exported_at"
on:

    "encrypted": {
      "method": "argon2id-chacha20poly1305",
      "salt": "...", "nonce": "...", "data": "..."
    }

Salt, nonce and data are hexadecimal. The key comes from the password, in UTF-8
and without spaces around it, with Argon2id version 1.3: 16 bytes of salt, 3
rounds, 64 MiB, 4 lanes, 32 bytes long. The data is encrypted with
ChaCha20-Poly1305, a nonce of 12 bytes, no extra data and the tag at the end.
Inside is the ZIP file as it would be without a password.


## 9 Background

### 9.1 How scanning works

You do not need this to use the program. It explains in short what happens when
you scan, and why two devices, or two computers, can give different results.

#### TCP/IP, the language of networks
Devices on a network send each other small pieces of data, called packets.
TCP/IP is the set of rules for that. TCP and UDP both belong to it, and so do
these:

  - IP gives every device an address and brings a packet to the right one, like
    the address on an envelope. There are two kinds: IPv4, such as 192.168.1.20,
    and the longer IPv6.
  - ARP finds the MAC address, the number of a network adapter, that belongs to
    an IPv4 address on your own network. IPv6 has Neighbor Discovery for that.
  - ICMP carries short messages about the network itself. Ping is one: "are you
    there?" Another says "nothing is listening on this port".

One device can run many services at once, such as a web page and file sharing.
The port number says which of them a packet is for. If the address is the
building, the port is the number of the door.

#### Subnets
A subnet is a group of addresses that belong together, such as all devices in
your home. Think of an address as a street and a house number: devices in the
same street reach each other directly. Everything else goes through the
gateway, which is your router or firewall.

The number after the slash says how much of the address is the street. An IPv4
address is 32 bits long, and each of its four numbers is 8 of them. With /24
the first three numbers are the street and the last one is the house:

    192.168.1.20/24     street 192.168.1, house 20

A smaller number after the slash means a bigger network:

    size    netmask            addresses    example
    /32     255.255.255.255            1    one device
    /28     255.255.255.240           16    192.168.1.0 to 192.168.1.15
    /24     255.255.255.0            256    192.168.1.0 to 192.168.1.255
    /23     255.255.254.0            512    192.168.0.0 to 192.168.1.255
    /16     255.255.0.0           65,536    192.168.0.0 to 192.168.255.255

In most subnets the first address stands for the network itself and the last
one for everybody in it, so a /24 has room for 254 devices.

This matters for a scan:

  - The size decides how many addresses are tried, and so how long it takes. A
    /16 has 256 times as many as a /24.
  - ARP and MAC addresses work only inside your own subnet.
  - A device in another subnet, such as a guest Wi-Fi, is not in the results
    unless you scan that subnet too, and the router may not let you through.

The Adapters page shows the subnet of your own computer. [2.2 Targets] shows how to
type one.

#### TCP and UDP
They are two ways to bring data to a port. TCP port 53 and UDP port 53 are
different doors, and one can be open while the other is closed.

  - TCP is like a telephone call. Both sides first agree to talk, everything that
    is sent is confirmed, and what gets lost is sent again. Web pages, mail, file
    sharing and Remote Desktop normally use it.
  - UDP is like a postcard. It is sent without asking first, and nobody confirms
    that it arrived. That is quick and simple, which suits looking up names
    (DNS), setting the clock, video calls, games and many VPNs. New web browsers
    use it for some web pages too.

A TCP connection starts in three steps, the "handshake":

    your computer    SYN       may I talk to you?
    the device       SYN-ACK   yes, go ahead
    your computer    ACK       good, we are connected

If nothing uses that port, the device normally answers RST instead: no.

#### What this program does
  1. It looks for devices. On your own network it uses ARP, ping and a few common
     TCP ports. Behind a router it uses ping and some more TCP ports.
  2. It tries every port you chose. For TCP it opens a connection, as a web
     browser would, and closes it again. A SYN scan stops after the second step
     of the handshake; see [2.7 SYN scan].
  3. For UDP it sends one small packet. For some services, such as DNS, that is a
     proper question they are likely to answer.
  4. It listens for a greeting from open TCP ports. Usual web ports get a simple
     request for a page.
  5. If nothing comes back, it waits for the timeout and tries again, as often as
     "Retries" says.

#### What an answer tells you

              TCP                              UDP
    open      the device said yes              something came back
    closed    the device said no               "nothing is listening here"
    timeout   silence, often a firewall        silence, which is normal

Closed is useful too: the device is there and it answers. Timeout is the
uncertain one. The packet, or the answer to it, may have been dropped or lost.
For UDP you cannot tell an open port that keeps quiet from a blocked one.

Open only means that a program accepts connections there. It does not say
whether that is good or bad. See [3.1 What the results mean] and [1.3 If you find
something strange].

#### Why devices differ
  - Windows computers have a firewall that is on from the start. It normally says
    nothing where others say no, so you see "timeout" instead of "closed", and
    often no answer to ping. Which ports are open can depend on whether the
    network is set to private or public.
  - Linux computers and servers often say "closed" clearly, unless a firewall is
    set up. What is open depends on what somebody installed.
  - Mac computers have few open ports until you turn on something under Sharing.
    Their firewall has a stealth mode, which ignores ping once somebody turns it
    on.
  - Phones and tablets have hardly any open ports, sleep a lot, and may use a
    random MAC address, so their maker stays unknown.
  - Printers, cameras, televisions and network storage often have several open
    ports, because offering services is their job. Many have a web page for their
    settings.
  - Many devices send only a few "nothing is listening here" messages each second.
    In a UDP scan some closed ports therefore show as "timeout".

#### Why the same scan differs from computer to computer
  - The place in the network matters most. From behind a router, over a VPN or
    from the guest Wi-Fi you see less, and no MAC addresses.
  - A device may allow one computer in and refuse another.
  - Systems remember ARP answers for different times. A device that was just
    unplugged can look different on a Mac computer or on OpenBSD; see [4.3 ARP, for
    devices that hide].
  - The SYN scan needs extra rights, and on Windows also Npcap.
  - macOS asks for permission before a program may look at the local network.

A good way to learn is to scan a device you know well, such as your own printer
or computer, and to look up each port you find under [2.4 Well-known ports].

### 9.2 Limits

  - A scan holds at most 1,048,576 addresses.
  - An IPv6 network cannot be tried address by address; see [2.5 IPv6].
  - MAC addresses appear for hosts on your own segment, on Windows,
    Linux, macOS, OpenBSD and FreeBSD.

### 9.3 About this program

By Harm Gerding, Hearthstone Consulting and Development Ltd., a managed IT
services provider (MSP) in Edmonton, Alberta, Canada.

#### Why this program exists
I have used open source software for many years and I promote it whenever I can,
but I never had the chance to contribute the way I wanted to. This program is my
contribution to the community.

At our company we work with Windows, Linux, OpenBSD and occasionally Mac.

#### The company
We look after computers and networks for businesses: networking, VPN, mail and web
servers, desktop support, data backup, protection against viruses and spam,
security alarms and video surveillance. We work mainly in the Edmonton area, and
give remote and on-site support across Canada.

#### Support and work
The program is free. Every feature is included for everyone, nothing is locked
behind a payment, and nothing ever will be. Donations are welcome but never
expected; a link for them will follow here. If you need help with your network or
IT, we are also available for work:

  https://www.hstone.com/

#### The official program
Only what you get from this page comes from me:

  https://github.com/hgerding/harms-network-scanner

Everybody may change the program and share it. The license asks that a changed
copy says clearly that it was changed, and when. If you got the program from
somewhere else, get it from this page to be sure. The file README there says how
to check a download with its checksum.


[1 Getting started]: #1-getting-started
[1.1 Start]: #11-start
[1.2 Check the results yourself]: #12-check-the-results-yourself
[1.3 If you find something strange]: #13-if-you-find-something-strange
[1.4 Responsible use]: #14-responsible-use
[2 Scan]: #2-scan
[2.1 The Scan page]: #21-the-scan-page
[2.2 Targets]: #22-targets
[2.3 Ports]: #23-ports
[2.4 Well-known ports]: #24-well-known-ports
[2.5 IPv6]: #25-ipv6
[2.6 Speed and accuracy]: #26-speed-and-accuracy
[2.7 SYN scan]: #27-syn-scan
[3 Results and devices]: #3-results-and-devices
[3.1 What the results mean]: #31-what-the-results-mean
[3.2 Kind of device]: #32-kind-of-device
[3.3 MAC addresses and makers]: #33-mac-addresses-and-makers
[3.4 Going to a device or a port]: #34-going-to-a-device-or-a-port
[3.5 Your own web address for a port]: #35-your-own-web-address-for-a-port
[3.6 The right-click menu]: #36-the-right-click-menu
[3.7 Ping and trace route]: #37-ping-and-trace-route
[3.8 DNS lookup and whois]: #38-dns-lookup-and-whois
[3.9 DNS queries: recursive and iterative]: #39-dns-queries-recursive-and-iterative
[3.10 Wake on LAN]: #310-wake-on-lan
[3.11 The certificate of a port]: #311-the-certificate-of-a-port
[3.12 Keep an answer with the scan]: #312-keep-an-answer-with-the-scan
[3.13 Sorting]: #313-sorting
[4 When something is missing]: #4-when-something-is-missing
[4.1 Why a device does not show up]: #41-why-a-device-does-not-show-up
[4.2 A Mac or Apple computer finds nothing]: #42-a-mac-or-apple-computer-finds-nothing
[4.3 ARP, for devices that hide]: #43-arp-for-devices-that-hide
[5 History]: #5-history
[5.1 The History page]: #51-the-history-page
[5.2 Comparing]: #52-comparing
[5.3 Exporting a scan]: #53-exporting-a-scan
[5.4 Send scans by email]: #54-send-scans-by-email
[5.5 A password for the file]: #55-a-password-for-the-file
[5.6 Import scans]: #56-import-scans
[5.7 Scans of clients]: #57-scans-of-clients
[5.8 Make a profile from a scan]: #58-make-a-profile-from-a-scan
[5.9 Clean up old scans]: #59-clean-up-old-scans
[5.10 Sites]: #510-sites
[6 Profiles and schedules]: #6-profiles-and-schedules
[6.1 Using profiles and schedules]: #61-using-profiles-and-schedules
[6.2 Command line of a profile]: #62-command-line-of-a-profile
[6.3 Repeating a scan with cron]: #63-repeating-a-scan-with-cron
[7 Adapters and settings]: #7-adapters-and-settings
[7.1 The Adapters page]: #71-the-adapters-page
[7.2 Languages]: #72-languages
[7.3 AI connector]: #73-ai-connector
[7.4 Start over and backups]: #74-start-over-and-backups
[8 Command line and files]: #8-command-line-and-files
[8.1 Commands]: #81-commands
[8.2 Files]: #82-files
[8.3 Changing the settings file by hand]: #83-changing-the-settings-file-by-hand
[8.4 Format of a file with scans]: #84-format-of-a-file-with-scans
[9 Background]: #9-background
[9.1 How scanning works]: #91-how-scanning-works
[9.2 Limits]: #92-limits
[9.3 About this program]: #93-about-this-program
