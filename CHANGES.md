# What changed

The newest version is at the top. Downloads are under
[Releases](https://github.com/hgerding/harms-network-scanner/releases). The program shows its own version under "About".

## 0.11.123, not released yet

- The downloads for the Raspberry Pi have "raspberry-pi" in their names. They also work on other computers with the same
  kind of Arm processor.

## 0.11.122, 2027-01-01

- The guide and the download page say clearly that the program runs without installing: unpack the file and start it.

## 0.11.121, released as part of 0.11.122

- Two windows that open at the same moment on Windows no longer get the same folder for their browser part.

## 0.11.120, released as part of 0.11.122

- On Windows you can drag a file with scans straight out of an open email onto the program. Saving it first is no longer
  needed.

## 0.11.119, released as part of 0.11.122

- Sending scans, importing scans, a password for the file, the right-click menu, ping and trace route, DNS lookup and
  whois, DNS queries, Wake on LAN and more each have a topic of their own in the guide, so its list shows them by name.
- New topic: "The right-click menu", with all that it offers on an address and on a port.

## 0.11.118, released as part of 0.11.122

- The guide is in nine numbered sections that follow the pages of the program, such as "5 History". The list on the left
  has the same order, in every language.
- GUIDE.md starts with a list of all topics. On GitHub you can click them, and in a text editor you can search for the
  number. "See" in the text is a link too.
- In a terminal, `guide` lists the sections and their topics, `guide 2.2` shows one topic and `guide 2` a whole section.
- New topics: "The History page", "Using profiles and schedules" and "The Adapters page".

## 0.11.117, released as part of 0.11.122

- A choice in the menu of the right mouse button does its work at once and shows only the answer. The menu can also open
  the device in the browser or in the program that fits the port. "More…" opens the whole box.
- A DNS server can be asked with a recursive query, for google.com, or with an iterative one, for a domain that it looks
  after itself. The answer says whether it looks after that domain and whether it offers recursion to this computer.

## 0.11.116, released as part of 0.11.122

- The new email also comes in front of the scanner when Windows refuses to switch to it. "Show the email" does the same.
- Opening the email, and ping and the other checks, no longer fail now and then with "The request is not supported
  (os error 50)" when the program was started with a double-click.

## 0.11.115, released as part of 0.11.122

- The certificate of a port always has a line for its alternative names, which says "none" when it has none.
- The box for an address or port shows when the answer came, so you see that pressing the button again did something. For
  a port the button then says "Check again".

## 0.11.114, released as part of 0.11.122

- "Send scans…" is one box. After that a note above the page says what happened to the file, and where the email is.
- The new email comes to the front on Windows, also when the email program starts slowly. "Show the email" in the note
  brings it back to the front.
- The steps to drag the file into the email only show when the email program did not take the file by itself.
- Several scans after each other stay fast on Windows. Looking up names of devices that have none kept running in the
  background, which took memory and made the next scans slower and slower.

## 0.11.113, released as part of 0.11.122

- Click the address of a device to ping it, trace the route to it, look up its name, or see who owns its domain (whois).
  The answer shows in the same box, and "Keep with the scan" saves it in History. It goes along when you send the scan.
- Wake on LAN turns on a device that is off, when the scan found its MAC address and the device allows it.
- Certificate: click a port to see until when its certificate is valid, who issued it, its alternative names, and what is
  wrong with it.
- The right mouse button on an address or a port shows the same choices in a menu.
- Click port 53 (DNS) and the program asks that server for google.com and says whether it answers.
- This version adds to the history file. Older versions of the program cannot open it after that.

## 0.11.112, released as part of 0.11.122

- The window opens again when the browser part of Windows behind it got stuck or its folder is damaged. Each window now
  uses a folder that is free, and starts with an empty one when it did not open the last time. Your scans and settings are
  not in that folder.
- A damaged scan history no longer keeps the window closed. It is kept under another name, and a new one starts. The
  window also opens while another window imports a large file.
- When the window cannot open, the program says why, instead of staying invisible.

## 0.11.110, released as part of 0.11.122

- "Send scans…" puts the file into the new email by itself when your email program is eM Client, Thunderbird or the
  classic Outlook. The new Outlook and email on a web page do not allow that, so there the folder with the file opens,
  and you drag it in.
- "Send scans…" remembers your note as well as your name for the next time. It never keeps the password.

## 0.11.109, released as part of 0.11.122

- Send scans to somebody else: "Send scans…" on the History page puts one, some or all of them in one ZIP file, with your
  name and a note if you like, and opens your email program.
- The file can be encrypted with a password if you want that. Nobody can open it without the password.
- Import scans from a client: drag the file onto the window, or choose it in History under "Clients". Keep the name that
  the client gave, change it, or add the scans to a client you already have. They stay apart from your own scans.
- A note goes with each file you received, and you can change it later.
- "Make profile…" on a saved scan makes a profile with all its settings. It suggests the adapter that is on the same
  network, or else the one with the gateway.
- "Clean up…" deletes the scans from before a day, of yourself or of one client. A client can be deleted with all scans.
  A backup is made first.
- The same on the command line: `export-history`, `clients` and `profile from-scan`.
- The guide describes the format of the file for other programs. It has a number, and room for more than scans.
- This version adds to the history file. Older versions of the program cannot open it after that.

## 0.11.108, released as part of 0.11.122

- Downloads for the Raspberry Pi: a `.deb` with the window for the 64-bit system, and the command line only for the
  64-bit and the 32-bit system. Other computers with a 64-bit Arm processor can use them too.

## 0.11.107, 2026-12-31

- The guide says "A Mac or Apple computer finds nothing", and the results say "Mac computer", so nobody reads it as a MAC
  address.
- "About" is the last part of the Settings page and the last topic of the guide.

## 0.11.106, released as part of 0.11.107

- The network and broadcast addresses of your own networks, such as .0 and .255, are no longer scanned or shown as
  devices. The program goes by the real size of the network.
- "Leave out" gets the new gateway when your computer moves to another network, also while the program is open, and
  when you choose another adapter after that. A gateway that you typed yourself stays.
- Comparing two scans no longer lists a service that only answered with another text, such as an FTP greeting with the
  time in it. A checkbox shows them (`--texts` on the command line). Another kind of service on a port is now listed.
- Your own web address for a port: click the port and choose "Own address…", or see "Own addresses for ports" under
  Settings. The usual way to open it stays.

## 0.11.105, 2026-12-30

- The command lines for another computer find the program in /usr/bin and in /usr/local/bin.
- The guide explains how to repeat a scan with cron. The program never changes your crontab itself.
- Installers: an `.msi` for Windows, a disk image (`.dmg`) for Mac, a `.deb` for Debian and Ubuntu, and an `.rpm` for
  Fedora and Red Hat. The downloads that need no installing stay.

## 0.11.104, released as part of 0.11.105

- The guide has a topic "A Mac or Apple computer finds nothing", in all five languages, and so do the [questions and answers](FAQ.md).

## 0.11.103, released as part of 0.11.105

- "Leave out" no longer keeps the gateway when it is none of the targets. It comes back when it is one of them. What
  you typed or emptied there yourself stays.

## 0.11.102, 2026-12-29

- "Command line" beside a profile shows the whole command with every setting written out, and the short one that uses
  the profile.
- New downloads with the command line only: one for every Linux, and the one for FreeBSD has a clearer name.

## 0.11.101, 2026-12-29

- "Command line" beside every profile and schedule shows what to type in a terminal, and how Windows Task Scheduler or
  cron can repeat a scan while the window is closed.

## 0.11.100, 2026-12-29

- Runs on FreeBSD and OPNsense, for the command line.
- First downloads for Mac, with an Apple chip and with an Intel processor.

## 0.11.99, 2026-12-29

- "Export as…" saves a scan for more programs, such as Excel, PDF, a web page, Nmap XML, NetBox, Zabbix, Ansible and Markdown.
- A connector (MCP) lets an AI program use the scanner. It is off until you turn it on, and then scans only networks
  that you approved.
- Every download has a checksum, and the README says what the official source is.

## 0.11.98, 2026-12-29

- Steps for adding a language, and "Check languages" to find mistakes in a language file.
- "About" is at the top of every page.
- Files that come from others are checked more strictly.

## 0.11.96 and 0.11.97, 2026-12-29

- Choosing another adapter always fills in its network, and the earlier targets can always be put back.

## 0.11.95, 2026-12-28

- The window and the guide are also in French, German, Dutch and Chinese, with templates for other languages.

## 0.11.91 to 0.11.94, 2026-12-28

- "Find IPv6 devices" takes the place of the targets, so only the devices it found are scanned.
- Choosing an adapter fills in its network, with a button to put the earlier targets back.
- The gateway stays left out however the adapter is named.
- The first box and the About page say who made the program.

## 0.11.86 to 0.11.90, 2026-12-28

- The name is now "Harm's Network Scanner", with a logo.
- The guide explains how scanning works, why a device may not show up, and what to do about a strange finding.

## Before that

- 2026-12-28: a zip for Windows and a package for Linux, ports 8006 and 8008 in the quick list, and your own addresses for
  the list of adapter makers.
- 2026-12-27: the first version, with a window and a command line, for Windows, Linux, macOS and OpenBSD. It has
  profiles, schedules, a history that shows what changed, port lists, MAC addresses with their makers, IPv6 devices
  and SYN scans.
