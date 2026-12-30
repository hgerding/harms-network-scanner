# Security policy

## Report a security problem

**Please do not open an issue for it.** Everybody can read issues, also people who would misuse what you found.

Send it privately instead:

1. Open [Report a vulnerability](https://github.com/hgerding/harms-network-scanner/security/advisories/new). You need a
   free GitHub account. The same form is behind the button "Report a vulnerability" on the tab "Security and quality".
2. Say which version and which system you use, what somebody could do with the problem, and the steps that show it.
3. Leave out details of your own network: names of devices and people, public IP addresses, MAC addresses, passwords and
   exported scans. Write 192.168.1.20 in place of a real address.

The report is not public, and the answer comes in the same place. If the form does not
open, make an [issue](https://github.com/hgerding/harms-network-scanner/issues/new/choose) that only says that you found a
security problem, without any details.

This is a free program that one person looks after, so an answer can take a while. Please give time for a repair before
you write about the problem in public.

## Which versions get repairs

Only the newest one under [Releases](https://github.com/hgerding/harms-network-scanner/releases). A repair comes as a new
version, so check first if the newest one still has the problem.

## What is a security problem here

For example:

- A device on the network can make the program run something, write or read a file, or crash, through its name, its
  greeting or another answer
- Something from a scanned device becomes active in an exported file, such as a script in HTML or a formula in Excel
- The connector for AI programs scans a network that was not approved, changes a setting, or works while it is off
- Another user of the same computer gets more rights through the program or its installer
- A download under Releases is not what it should be

These are not:

- The program can scan networks. That is what it is for, and [only with permission](README.md#responsible-use).
- Windows and macOS warn that the publisher is unknown. The downloads are not signed;
  [compare the checksum](README.md#the-official-source).
- An open port or a weakness that the program found in one of your devices. Ask the maker of that device.

For everything else that does not work, use the [normal form](CONTRIBUTING.md#report-a-problem).
