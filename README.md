<img src="logo/logo.svg" width="128" alt="A train track running into the distance, with yellow and black striped rails">

# Harm's Network Scanner

A complete network and port scanner in Rust with a desktop window, a scriptable command line and a
history that shows what changed.

![The window with a finished scan: six devices with their names, kinds, makers and open ports](pictures/window.png)

*The devices in this picture are made up.*

> Scan only networks you own or have written permission to test.

**New here?** [Questions and answers](FAQ.md) explains in plain words what it does, if it is safe, and why a
device may not show up.

## What it does

- Reads blocks, netmasks, ranges, wildcards, lists, files and names, and shows what they cover before sending anything
- Finds hosts by ARP, ping and TCP, without administrator rights, and reports alive, down or unknown
- Finds the IPv6 devices on the local network, and shows the IPv4 and IPv6 addresses of a device together
- Opens SSH, Telnet, Remote Desktop, shared folders, FTP, VNC or a web page for the port you click
- Ping, trace route, DNS lookup, whois and Wake on LAN for the address you click, and a test for DNS servers
- Shows the certificate of a port: until when it is valid, who issued it, its alternative names, and what is wrong with it
- Scans TCP and UDP ports, IPv4 and IPv6, and reads greetings from open ports
- SYN scan, for who wants it: on Windows it requires [Npcap](https://npcap.com), which is installed separately and has
  [its own license](https://github.com/nmap/npcap/blob/master/LICENSE); on the other systems it requires root
- Shows the MAC address of each device on your own network and who made its adapter, or why there is none
- Guesses what kind of device each one is, such as a printer, a camera or a Windows computer, and says why
- Saves every scan in SQLite with the settings used, and keeps partial results when stopped
- Compares two scans, only where both really looked
- Sends scans to somebody else as one file, with a password if you like, and keeps the scans you receive apart under the
  name of each client
- Exports a scan as Excel, PDF, HTML, Markdown, CSV and JSON, and for Nmap, NetBox, Zabbix and Ansible
- Has a connector (MCP) for AI programs. It is off until you turn it on, and an AI can only scan networks that you
  approved, unless you change that. It can never add networks or change settings
- Profiles, site labels, schedules
- The window and guide in English, French, German, Dutch and Chinese. Most translations were made by AI, so
  [help with the words is welcome](languages/README.md), and adding a language takes no programming

[GUIDE.md](GUIDE.md) explains all of it, with a list of topics to click. It is built into the program too (`guide`, or the
Guide tab).

## Download it

Ready-made programs are under [Releases](https://github.com/hgerding/harms-network-scanner/releases). If there is none for
your system yet, [compile it](#compile-it-yourself). [CHANGES.md](CHANGES.md) lists what is new in each version.

**You do not have to install it.** Download the file for [without installing](#without-installing), unpack it, and start the
program in it. With [an installer](#with-an-installer) it is also in the menu, for everybody on the computer. Both are the same
program and keep your scans and settings in the same place, so you can change from one to the other.

### Without installing

1. Download the file for your system from the table below.
2. Unpack it, in any folder or on a USB stick. On Windows: right-click the file and choose "Extract All…". Do not start the
   program from inside the zip.
3. Start the program in the unpacked folder:
   - Windows: double-click `harms-network-scanner.exe`.
   - Mac: double-click "Harms Network Scanner". [The first time](#the-first-time-on-a-mac) macOS asks for an extra step.
   - Linux: start `./harms-network-scanner` in a terminal in that folder, or double-click it if your desktop allows that.

On Windows and Linux you need no administrator for this. To remove the program, delete the folder. Your scans and settings are not in it; the guide
says [where they are](GUIDE.md#82-files).

| System | File | Good to know |
|---|---|---|
| Windows 10 and 11 | `...-windows.zip` | Windows may say that it protected your PC. If the checksum is right, choose "More info", "Run anyway" |
| Mac with an Apple chip (M1 or newer) | `...-mac-apple.zip` | [The first time on a Mac](#the-first-time-on-a-mac) |
| Mac with an Intel processor | `...-mac-intel.zip` | The same |
| Linux with a window, 64-bit Intel or AMD | `...-linux-window-x86_64.tar.gz`, or `...-linux-window-raspberry-pi-arm-64-bit.tar.gz` for a Raspberry Pi and other 64-bit Arm computers | Start `harms-network-scanner`. If WebKit is missing for the window, it shows the command that installs it |
| Linux, command line only, 64-bit Intel or AMD | `...-linux-command-line-x86_64.tar.gz` | One program that needs nothing else, for servers and older systems. Start with `./harms-network-scanner --help` |
| Raspberry Pi and other Arm computers, command line only, 64-bit system | `...-linux-command-line-raspberry-pi-arm-64-bit.tar.gz` | The same |
| Raspberry Pi, command line only, 32-bit system | `...-linux-command-line-raspberry-pi-arm-32-bit.tar.gz` | The same. Made for every model, also the first one and the Zero |
| FreeBSD and OPNsense, command line only, 64-bit Intel or AMD | `...-freebsd-command-line-x86_64.tar.gz` | [How to install it on OPNsense](freebsd/OPNSENSE.md) |
| OpenBSD | none | [Compile it](#compile-it-on-openbsd) |

### With an installer

| System | File | How |
|---|---|---|
| Windows 10 and 11 | `...-windows.msi` | Double-click it. It asks for an administrator and installs for everybody on the computer |
| Mac with an Apple chip (M1 or newer) | `...-mac-apple.dmg` | Open it and drag the app to Applications. Then see [the first time on a Mac](#the-first-time-on-a-mac) |
| Mac with an Intel processor | `...-mac-intel.dmg` | The same |
| Debian 12, Ubuntu 22.04 and newer, 64-bit Intel or AMD | `...-linux-window-x86_64.deb` | `sudo apt install ./` and the name of the file |
| Raspberry Pi with the 64-bit system, and other 64-bit Arm computers with Debian 12, Ubuntu 22.04 or newer | `...-linux-window-raspberry-pi-arm-64-bit.deb` | The same. [More about the Raspberry Pi](#raspberry-pi) |
| Fedora and Red Hat 10, 64-bit Intel or AMD | `...-linux-window-x86_64.rpm`, or `...-linux-window-raspberry-pi-arm-64-bit.rpm` for 64-bit Arm | `sudo dnf install ./` and the name of the file |

A newer version installs over the older one, and your scans and settings stay, also when you remove the program.
[More about installing](#install-update-and-remove) is below.

### The first time on a Mac

On a Mac, the menu with the apple, "About This Mac", shows which chip it has. The app is not signed with a paid Apple
account, so macOS refuses it once:

1. Open the app, from Applications or from where you unpacked it. Close the message with "Done", not "Move to Trash".
2. Open System Settings, "Privacy & Security", and scroll down. Press "Open Anyway", and once more in the message
   that follows. After that it opens like every other app.
3. When you start the first scan, allow it to find devices on your local network. Without that it finds nothing.
   [How to allow it later](FAQ.md#why-does-my-mac-or-apple-computer-find-nothing)

## Install, update and remove

Windows:

- The program is in the Start menu. In a new terminal, `harms-network-scanner` works in every folder.
- To remove it: Settings, Apps, Installed apps.
- To roll it out to many computers without questions, as an administrator:
  `msiexec /i harms-network-scanner-<version>-windows.msi /qn`. With `DESKTOP=1` behind it there is a shortcut on the
  desktop too. The file works with Group Policy, Intune and similar tools for managing computers.
- Windows shows "Unknown publisher", because the file is not signed. Compare the checksum first.

Linux:

- The program is in the menu, and `harms-network-scanner` works in a terminal. It is in `/usr/bin`, with what belongs
  to it in `/usr/lib/harms-network-scanner`.
- On a server without a screen, leave out what only the window needs:
  `sudo apt install --no-install-recommends ./<file>.deb`, or
  `sudo dnf install --setopt=install_weak_deps=False ./<file>.rpm`.
- If you put a copy in `/usr/local/bin` yourself earlier, remove it. A terminal would keep starting that one.
- To remove the program: `sudo apt remove harms-network-scanner` or `sudo dnf remove harms-network-scanner`.
- Red Hat 10 has WebKit, which the window needs, only in EPEL.

Mac: to update, drag the newer app to Applications and choose "Replace". To remove it, drag it to the Trash.

An installer never sets up repeated scans. "Command line" beside a schedule in the program shows the line for cron or
for Windows Task Scheduler, and you add it yourself. If you remove the program, remove such lines too.

### Raspberry Pi

`dpkg --print-architecture` in a terminal shows which system the Pi has:

- `arm64` is the 64-bit system. With Raspberry Pi OS 12 (Bookworm) or newer, install the `.deb` that ends in
  `raspberry-pi-arm-64-bit.deb`. It has the window and the command line. For a Pi without a screen, leave out what
  only the window needs, as above.
- `armhf` is the 32-bit system. There is only the command line for it, in the file that ends in
  `raspberry-pi-arm-32-bit.tar.gz`.

On an older Raspberry Pi OS, use the file with the command line only.

## The official source

Only what you get from <https://github.com/hgerding/harms-network-scanner> comes from Harm Gerding. The
license allows everybody to change the program and to share it, and it asks that a changed copy says
clearly that it was changed, and when. If you got the program elsewhere, compare it with the one here.

Every release has a small file that ends in `-checksums.txt`, with the checksum of each package. If yours is another
one, the file is damaged or was changed. In the folder with both files, with the right version:

- Windows, in PowerShell: `Get-FileHash harms-network-scanner-<version>-windows.zip`, and compare it with the
  line for Windows in the small file. Capital letters make no difference.
- Linux: `sha256sum --ignore-missing -c harms-network-scanner-<version>-checksums.txt` answers OK.
- Mac: `shasum -a 256 --ignore-missing -c harms-network-scanner-<version>-checksums.txt` answers OK.

Take the checksum from the official page, not from the place where you got a copy.

## Built with

| Tool | What it does here |
|---|---|
| [Rust](https://www.rust-lang.org) | the language of the whole program |
| [Dioxus](https://dioxuslabs.com) | the window. It shows its pages with what the system has for that: WebView2 on Windows, WebKit elsewhere |
| [Tokio](https://tokio.rs) | runs hundreds of connections at once |
| [SQLite](https://sqlite.org), through [rusqlite](https://github.com/rusqlite/rusqlite) | the history of scans, in one file on your computer |
| [Argon2 and ChaCha20-Poly1305](https://github.com/RustCrypto) | the password on a file with scans |
| [clap](https://github.com/clap-rs/clap) | the command line and its help |
| [netdev](https://github.com/shellrow/netdev) | the list of network adapters |
| [socket2](https://github.com/rust-lang/socket2) | connections through the adapter that you choose |
| [surge-ping](https://github.com/kolapapa/surge-ping) | ping on Linux and Mac |
| [windows-sys](https://github.com/microsoft/windows-rs) | ping, ARP and more on Windows, through Windows itself |
| [serde](https://serde.rs), [toml](https://github.com/toml-rs/toml) and [csv](https://github.com/BurntSushi/rust-csv) | the settings file, and JSON and CSV |
| [chrono](https://github.com/chronotope/chrono) | dates and times |

Excel and PDF files, the SYN scan and the AI connector have their own code here. [CRATES.md](CRATES.md)
lists everything, also what these bring along.

## Responsible use

This is a tool for looking after networks that you own or have permission to scan. Like most network
tools it can also be misused, and what makes it useful cannot be separated from that. Scanning without
permission may be against the law or your provider's rules. You are responsible for how you use it.

It is provided as is, without warranty of any kind.

## Free, all of it

This program is free, and every feature is included for everyone. Nothing is locked behind a payment, and
nothing ever will be. If it saves you time and you would like to say thanks, donations are welcome, but
you never have to. A link for them will follow here.

## Compile it yourself

First get the source: on [the official page](https://github.com/hgerding/harms-network-scanner) press
"Code" and "Download ZIP", and unpack it. Or use `git clone https://github.com/hgerding/harms-network-scanner.git`.

With [Rust](https://rustup.rs) installed, these two are enough on Windows. The steps for each system are below.

```
cargo run --release                          # opens the window
cargo run --release -- scan 192.168.1.0/24   # scans from the terminal
```

The first time takes several minutes. After that only what changed is compiled again.

## Compile it on Windows

1. Install Rust from <https://rustup.rs>: download `rustup-init.exe` and run it. If it says that the
   Visual Studio C++ Build Tools are missing, let it install them. Rust needs their linker.
2. Close the terminal and open a new PowerShell, so that it finds `cargo`.
3. Go to this folder and compile:

   ```
   cd C:\Projects\harms-network-scanner
   cargo build --release
   ```

The finished program is `target\release\harms-network-scanner.exe`. Double-click it, or copy
it anywhere; it needs no other files. The window uses WebView2, which comes with Windows 11 and is on
most Windows 10 computers.

To give the program to somebody else, make a zip:

```
powershell -ExecutionPolicy Bypass -File windows\make-zip.ps1
```

It is `target\harms-network-scanner-<version>-windows.zip`. The program in it needs no other files, and the
script leaves the names of your own folders out of it. After that, `windows\make-installer.ps1` makes the `.msi` in
the same way. It needs WiX Toolset 3.14, and its first lines say how to get that. Mail programs often refuse a program, also inside
a zip, so send a link to the file instead.

## Compile it on Linux

For Debian and Ubuntu; other systems have the same packages under similar names.

1. Install a C compiler and the libraries, then Rust:

   ```
   sudo apt install curl build-essential pkg-config libssl-dev \
     libwebkit2gtk-4.1-dev libgtk-3-dev libxdo-dev
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   . "$HOME/.cargo/env"
   ```

2. Go to this folder and compile:

   ```
   cargo build --release
   ```

The finished program is `target/release/harms-network-scanner`. It contains the window, and Linux starts
it only where WebKit is installed, also for typed commands.

For a server without a screen, compile only the command line. It needs none of the three libraries on the
second line, neither to compile nor to run:

```
cargo build --release --no-default-features
```

To give the program to other Linux computers, make a package instead:

```
sh linux/make-package.sh
```

For the command line only, `sh linux/make-command-line-package.sh` makes one program that starts on every Linux
with the same kind of processor. Its first lines say what it needs.

The first package is `target/harms-network-scanner-<version>-linux-window-x86_64.tar.gz`, or with the name of another processor.
Unpack it anywhere and start `harms-network-scanner` in it. Keep the files in it together. Typed
commands work without WebKit. Where WebKit is missing for the window, the program says so and shows the
command that installs it. The other computer needs a Linux that is about as new as yours, or newer.

After that, `sh linux/make-installers.sh` makes the `.deb` and the `.rpm` from it.

## Compile it on a Mac

1. Install Apple's compiler and then Rust, in Terminal:

   ```
   xcode-select --install
   curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
   . "$HOME/.cargo/env"
   ```

2. Go to this folder, compile, and make the app:

   ```
   cargo build --release
   sh mac/make-app.sh
   ```

The app is `target/Harms Network Scanner.app`; drag it to Applications. The window uses WebKit, which is
part of macOS. When the first scan starts, macOS asks whether the app may find devices on your local
network. Without that permission it finds nothing there. Started from Terminal it needs no permission.

On the Mac that made it, the app just opens. For other Macs the script also makes a zip and a disk image, and there people have to
allow it once, as [described above](#download-it).

## Compile it on OpenBSD

As root, install the packages:

```
pkg_add git rust webkitgtk41 gtk+3 xdotool
```

Then, as yourself:

```
git clone https://github.com/hgerding/harms-network-scanner.git
cd harms-network-scanner
ulimit -d $(ulimit -H -d)
cargo build --release
target/release/harms-network-scanner
```

The program is `target/release/harms-network-scanner`. The window needs X, like every window there. For the
command line alone, only the package `rust` is needed: `cargo build --release --no-default-features`.
It was tried on OpenBSD 8.0, where compiling took 20 minutes on a small virtual computer. The line
with `ulimit` lets the compiler use enough memory.

## On FreeBSD and OPNsense

The FreeBSD version is for the terminal only. [freebsd/OPNSENSE.md](freebsd/OPNSENSE.md) shows how to install it on an OPNsense
firewall, make a first scan and remove it again. It is an extra program there, not an official plugin. On FreeBSD
itself the same steps work.

To compile it, on FreeBSD 14.3 or newer: `pkg install rust git`, get the source, and run `sh freebsd/make-package.sh` in
its folder.

## If it does not compile

- `error: linker link.exe not found` (Windows): the C++ Build Tools are missing. Run the Visual Studio
  Installer and add "Desktop development with C++".
- `failed to remove file ... Access is denied` (Windows): the program is still running. Close it first.
- An older Rust complains about the edition or a version: `rustup update`.

## Other builds

| Build | Command |
|---|---|
| Everything | `cargo build --release` |
| Terminal only, no graphics dependencies | `cargo build --release --no-default-features` |

## The crates, for an audit

This version is built from 336 crates, most of them for the window (254). It asks for 17 by name, and
`Cargo.toml` says above each of those what it is for. [CRATES.md](CRATES.md) lists all 336 with their
purpose, publisher and license, grouped by the crate that brings them in, and marks the 79 that run code
while compiling.

Things to know before you start:

- `cargo audit` reports `chrono` (dates and times) as unmaintained, RUSTSEC-2026-0543. That is no known
  weakness, but nobody promises to fix one.
- The SQLite database in `rusqlite` is written in C.
- Code here that calls the system directly is in `src/main.rs` and, in the core, in `neighbours.rs`, `net.rs`, `plan.rs`,
  `discover.rs`, `link.rs`, `bsd.rs` and `probe/connect.rs`. Search for `unsafe`.
- The command line alone needs 82 crates: `cargo build --release --no-default-features`.
- Version 2 (`harms-network-scanner-windows-gui-only`) does the same work with two.

## Data that comes with it

`crates/harms-network-scanner-core/data/makers.txt` says who made a network adapter. It is IEEE's
public registry (MA-L, MA-M, MA-S) of 2026-12-25, taken from the npm package
[oui-data](https://github.com/silverwind/oui-data) 2.1.89, Copyright (c) silverwind, BSD 2-Clause; the full
text is in the file `LICENSE` beside it. `makers.rs` starts `curl` from the system to fetch a newer list, only
when asked.

## Also in this repository

- [harms-network-scanner-windows-gui-only](harms-network-scanner-windows-gui-only/README.md) is a smaller
  scanner for Windows with almost no libraries. Its window uses the controls of Windows itself.

## Layout

| Path | What it is |
|---|---|
| `crates/harms-network-scanner-core/` | all scanning, storage and comparison; no user interface |
| `src/cli.rs` | the command line |
| `src/gui/` | the window (Dioxus) |
| `languages/` | the words of the window and the guide in other languages |

`cargo test --workspace` runs the tests, including real scans of sockets opened on this computer.

## License

Copyright (C) 2026 hgerding

This program is free software: you can redistribute it and/or modify it under the terms of the GNU
Affero General Public License as published by the Free Software Foundation, either version 3 of the
License, or (at your option) any later version. The full text is in [LICENSE](LICENSE).

In short: anyone may use, change and share it. Whoever passes it on, or lets others use a changed
version over a network, must give them the source code under the same license.

The crates it uses keep their own licenses, which are listed in [CRATES.md](CRATES.md).
