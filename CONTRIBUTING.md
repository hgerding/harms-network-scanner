# Helping with Harm's Network Scanner

Thank you for wanting to help. You do not have to be a programmer: a clear report or a better word is worth a lot.
Please be kind to each other; the [code of conduct](CODE_OF_CONDUCT.md) says what that means here.

**Everybody can read what you post here.** Leave out your own network, also in pictures: names of devices and people,
public IP addresses, MAC addresses, passwords and exported scans. Write 192.168.1.20 in place of a real address.

## Report a problem

1. Look in the [questions and answers](FAQ.md) first. They explain why a device may not show up.
2. Check if the [newest version](https://github.com/hgerding/harms-network-scanner/releases) still has the problem.
3. Press ["New issue"](https://github.com/hgerding/harms-network-scanner/issues/new/choose) and fill in the form.

Is it a security problem? Do not post it there, but [report it privately](SECURITY.md).

## Suggest something

Open an [issue](https://github.com/hgerding/harms-network-scanner/issues/new/choose) and say what you want to do and what
is in the way now. That helps more than only the name of a feature.

## Correct a word or add a language

[languages/README.md](languages/README.md) shows how. It takes no programming.

## Change the program

1. For more than a small repair, open an issue first, so that you do not work for nothing.
2. Read [AGENTS.md](AGENTS.md). Its rules are for people and for AI tools. The limits there that protect other people
   stay, such as the warnings about permission and what the AI connector may do.
3. Change one thing at a time. The README shows [how to compile the program](README.md#compile-it-yourself).
4. Run `cargo test --workspace`. Its scans are of sockets that it opens on your own computer.
5. Send a pull request against `main`. Say what changes for somebody who uses the program, and on which system you
   tried it.

Good to know:

- Please ask before you add a crate. Fewer of them means less to check.
- `harms-network-scanner-windows-gui-only` has [its own rules](harms-network-scanner-windows-gui-only/AGENTS.md).
- One person looks after this, so an answer can take a while, and not every change can be taken in.

## License

The program is under the [GNU Affero General Public License](LICENSE), version 3 or later. What you send in comes under
the same license, and you keep the copyright on it. Send only what you made yourself or may share under that license, and
say where it comes from if it is not your own.
