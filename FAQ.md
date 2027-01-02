# Questions and answers

Short answers in plain words. The [guide](GUIDE.md) has the details, and is also in the program under "Guide".

- [What is it for?](#what-is-it-for)
- [Am I allowed to use it?](#am-i-allowed-to-use-it)
- [Can a scan do harm?](#can-a-scan-do-harm)
- [Does it send my data anywhere?](#does-it-send-my-data-anywhere)
- [How do I get it?](#how-do-i-get-it)
- [Do I have to install it?](#do-i-have-to-install-it)
- [Why does Windows or my virus scanner warn about it?](#why-does-windows-or-my-virus-scanner-warn-about-it)
- [How do I scan my own network?](#how-do-i-scan-my-own-network)
- [Why does a device not show up?](#why-does-a-device-not-show-up)
- [Why does my Mac or Apple computer find nothing?](#why-does-my-mac-or-apple-computer-find-nothing)
- [Where is my router?](#where-is-my-router)
- [I see a device I do not know. Was I hacked?](#i-see-a-device-i-do-not-know-was-i-hacked)
- [An open port, is that bad?](#an-open-port-is-that-bad)
- [How is it different from Nmap?](#how-is-it-different-from-nmap)
- [Do I need Npcap or administrator rights?](#do-i-need-npcap-or-administrator-rights)
- [What can the AI connector do?](#what-can-the-ai-connector-do)
- [What does it cost?](#what-does-it-cost)
- [How do I report a problem?](#how-do-i-report-a-problem)
- [How do I add my language or correct a word?](#how-do-i-add-my-language-or-correct-a-word)

## What is it for?

It shows which devices are on a network, such as computers, phones, printers and cameras, and which services they
offer. It keeps every scan, so you can see later what is new, gone or changed.

## Am I allowed to use it?

On your own network at home, usually yes. Anywhere else you need permission, best in writing. That includes the
network at work, unless looking after it is your job. Scanning without permission may be against the law or the
rules of your internet provider. This is not legal advice; the rules differ from country to country.

See "RESPONSIBLE USE" in the guide.

## Can a scan do harm?

It only asks devices questions. It does not guess passwords, break in or change anything on them. Still, a scan
can set off alarms, get your address blocked for a while, or upset fragile equipment, such as old printers and
machines in a factory. Be careful with those, and make the scan slower.

## Does it send my data anywhere?

Scans and settings stay in files on your own computer. There is no account, no advertising, and the program does
not report to anybody how you use it. These things do leave your computer:

- The scan itself, to the addresses that you scan.
- Questions for the names of the devices, to the DNS server that your computer uses. On many networks that is the
  router. If you do not want this, turn off "Look up host names" under "More options".
- The download of a new list of adapter makers, only when you press "Update list…". Your addresses are not in it.
- Whatever you open yourself, such as a link or the web page of a device.
- What an AI program reads, if you turn the AI connector on. See [below](#what-can-the-ai-connector-do).

## How do I get it?

Ready-made programs are under [Releases](https://github.com/hgerding/harms-network-scanner/releases). The
[README](README.md#download-it) says which file is for which system, and what a Mac asks the first time. If there is
none for your system yet, the README shows step by step how to compile it.

## Do I have to install it?

No. Download the `.zip` for Windows or a Mac, or the `.tar.gz` for Linux, unpack it, and start the program in it. On
Windows and Linux it needs no administrator. To remove it, delete the folder. The [README](README.md#without-installing) shows it step by step.

## Why does Windows or my virus scanner warn about it?

Windows shows "Windows protected your PC" for a downloaded program that it does not know yet. The program has no
paid signature that says who made it, so Windows cannot tell. A Mac says something similar. Some virus scanners also warn about every network
scanner, because burglars could use one too.

Do not simply click a warning away. Make sure that the program comes from the official page and that its
[checksum](README.md#the-official-source) is right. If you are still not sure, compile it yourself from the source.

## How do I scan my own network?

Open the program. It usually fills in the network of your computer. If the box is empty, press "My network". Then
press "Start scan". The first result takes from seconds to a few minutes.

## Why does a device not show up?

Most often it is turned off, asleep or on another network, such as the guest Wi-Fi. Phones often sleep. Wake the
device up and scan again. The guide lists all the usual reasons under "WHY A DEVICE DOES NOT SHOW UP".

## Why does my Mac or Apple computer find nothing?

Most likely the computer does not let the program look at your network. Since macOS 15 it asks for that at the first
scan, and without your permission every device seems to be missing. To allow it:

1. Choose the Apple menu, "System Settings", and click "Privacy & Security" in the sidebar. You may need to scroll down.
2. Click "Local Network".
3. Turn on "Harm's Network Scanner".
4. Quit the program, open it again and start the scan again.

If the program is not in that list, start a scan first, and choose "Allow" when the computer asks. Apple describes the
same steps in [its own help](https://support.apple.com/guide/mac-help/control-access-to-your-local-network-on-mac-mchla4f49138/mac).

## Where is my router?

The program leaves the gateway, which is your router or firewall, out of a scan, because some routers block a
computer that scans them. To scan it too, empty the box "Leave out".

## I see a device I do not know. Was I hacked?

Usually not. It is often a phone, a television or a lamp under a name you do not recognize. The kind of device is
a guess, and guesses can be wrong. Find out what it is before you delete or wipe anything. The guide helps step by
step under "IF YOU FIND SOMETHING STRANGE".

## An open port, is that bad?

Not by itself. A port is like a door for one service, and a printer has to have one open to print. It is worth a
look when you do not know why it is open. The guide explains the common ones under "WELL-KNOWN PORTS".

## How is it different from Nmap?

[Nmap](https://nmap.org) can do much more: it finds out versions and operating systems, and has hundreds of
scripts. It has a window of its own too, called Zenmap, which is made around Nmap's commands.

This program is for people who want to click instead of learning commands. It shows devices with their maker and a
guess of what they are, keeps a history, compares scans, and has an explanation next to most things. It does not use
Nmap. It can save a scan as Nmap XML for other programs that read it.

## Do I need Npcap or administrator rights?

No. Only "SYN", a special way of scanning under "More options", needs them: Npcap on Windows, and root rights on
the other systems. The normal way finds the same open ports in nearly every case. See "SYN SCAN" in the guide.

## What can the AI connector do?

It lets an AI program on your computer start scans and read the results. It is off, and stays off until you turn it
on yourself in Settings. It can be badly abused if it is used improperly, so read "AI CONNECTOR" in the guide first.

- The AI can scan only the networks that you approved, unless you change that yourself.
- Through the connector it can never add a network, change a setting or delete a scan.
- An AI program that may also run commands or change files on your computer could get around this.
- If the AI runs at a company, the results of your scans go to that company.

## What does it cost?

Nothing. Every feature is included for everybody, and nothing will ever be locked behind a payment. The license is the
[AGPL](LICENSE): you may use, change and share it, and whoever shares a changed version shares its source too.

## How do I report a problem?

Press ["New issue"](https://github.com/hgerding/harms-network-scanner/issues/new/choose) and fill in the form. You
need a free GitHub account.

Everybody can read what you write there. **Do not post your own network:** no names of devices or people, no public
IP addresses, no MAC addresses, no passwords, and no exported scans. Cover them in pictures too.

## How do I add my language or correct a word?

You do not have to be a programmer. For a better word, press ["New
issue"](https://github.com/hgerding/harms-network-scanner/issues/new/choose) and write the old and the new one. For a
new language, copy a text file and translate it; [languages/README.md](languages/README.md) shows how.
