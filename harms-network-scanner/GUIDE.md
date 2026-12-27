HARMS NETWORK SCANNER: USER GUIDE

Scan only networks you own or have written permission to test.


START

Run the program without arguments, or double-click it, to open the window.
Give it a command to use it from a terminal. --help lists every command.

  harms-network-scanner scan 192.168.1.0/24


TARGETS

  192.168.1.0/24                  a block
  192.168.1.77/24                 the same block; the whole block is scanned
  192.168.1.0 255.255.255.0       the same, with a netmask
  192.168.1.*                     the same, with a wildcard in the last number
  192.168.1.10-20                 a range in the last number
  192.168.1.250-192.168.2.5       any range
  printer.local                   a name, looked up when the scan starts
  2001:db8::10                    IPv6, one address or a small range

Separate several targets with commas, spaces or new lines. An address listed
twice is scanned once. --exclude leaves addresses out, and --targets-file reads
targets from a file.

"describe" (or "scan --describe") shows what would be scanned and sends nothing.



ARP, FOR DEVICES THAT HIDE

On your own network every device must answer the question "who has this
address?", called ARP, even when its firewall blocks ping and every port. The
normal way to find hosts uses it already, together with ping and a few ports.
Such a device shows as alive, with its MAC address. It is asked again in every
scan, so a device that was just unplugged does not count as present.

  scan 192.168.1.0/24 -p none --discovery arp

uses ARP alone and makes a quick list of what is plugged in. In the window it is
"Find hosts: ARP only" under More options.

ARP does not travel through a router. For any other range, such as a branch
office or a network behind a VPN, it finds nothing and MAC addresses cannot be
seen. The program warns about that. To use ARP there, run the program on a
computer in that network.


PORTS

  -p 22,80,8000-8100     TCP ports
  -p common              about 130 well-known services (the default)
  -p well-known          1 to 1023
  -p web                 usual web ports
  -p all                 1 to 65535
  -p none                only find hosts
  -u 53,161  -u common   UDP ports (none by default)


WHAT THE RESULTS MEAN

Hosts
  alive     something answered
  down      on your own network segment, nobody answered ARP
  unknown   no answer, which does not prove that nobody is there

Ports
  open      it accepted the connection, or a UDP service replied
  closed    the host is there and refused
  timeout   no answer. For TCP this is usually a firewall. A silent UDP port may
            be open, because most UDP services ignore questions they do not know.

The service name is only the usual use of that port number. The banner is what
the service really said. Text is sent only to plain web ports; other ports are
just listened to.


COMMANDS

  scan TARGETS          scan and save; add --diff to see what changed
  describe TARGETS      show what a scan would do
  interfaces            network adapters, and what is possible on this computer
  history               saved scans
  show [ID]             one saved scan
  diff [ID]             changes since the previous scan of the same target
  diff ID --since ID    changes between any two scans
  delete ID             delete a saved scan
  profile save NAME     save scan options under a name (also: list, remove)
  scan --profile NAME   use them again; other options given still win
  schedule add NAME --every 6h
  schedule run          run schedules as they come due
  schedule run --once   run what is due and stop, for Windows Task Scheduler
  guide [TOPIC]         this guide, or one topic of it, such as: guide arp

-o json and -o csv change the output of scan and show; most lists offer json.
Results go to stdout and messages to stderr, so this works:

  harms-network-scanner scan 192.168.1.0/24 -q -o json | jq .

Ctrl-C stops a scan and keeps what it found. A second Ctrl-C quits at once.
Exit codes: 0 done, 1 failed, 2 wrong usage, 130 stopped.


SITES

Private ranges repeat: 192.168.1.0/24 at one client is not the one at home. Give
scans a --site label and their histories stay apart.


COMPARING

Only ports that both scans really probed are compared, so scanning more ports
does not produce false "new" ports. Differences in settings are listed first.


SPEED AND ACCURACY

  -t 1000    milliseconds to wait for an answer
  -r 1       extra tries when nothing answers
  -c 256     probes at once; lower it if results differ from run to run
  --rate N   at most N probes per second, for slow links and VPNs
  --skip-unknown   do not port-scan silent addresses; faster, but it misses
                   hosts that hide from discovery


SYN SCAN

--technique syn never completes a connection. It needs administrator or root
rights and a build with the raw-scan feature, which on Windows also needs Npcap
and its SDK. It works for IPv4 over Ethernet or Wi-Fi. The normal connect scan
finds the same open ports without any of that.


FILES

  Windows   settings  %APPDATA%\harms-network-scanner\config\config.toml
            history   %LOCALAPPDATA%\harms-network-scanner\data\scans.db
  Linux     settings  ~/.config/harms-network-scanner/config.toml
            history   ~/.local/share/harms-network-scanner/scans.db

--data-dir FOLDER keeps both in one folder instead.


LIMITS

  A scan holds at most 1,048,576 addresses.
  An IPv6 network cannot be swept; list the hosts you know.
  Ping covers IPv4 only on Windows. IPv6 hosts there are found through TCP.
  MAC addresses appear for hosts on your own segment, on Windows and Linux.
