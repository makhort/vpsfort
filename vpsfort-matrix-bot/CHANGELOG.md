# Changelog

Each release's section is what its GitHub Release shows; the format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## 0.3.6 - 2026-12-01

sha2 0.11.3.

- sha2 0.11.3: 0.11.2, which the bot had, was yanked from crates.io (cargo audit, and so the CI's audit step, refuses a yanked crate).

## 0.3.5 - 2026-11-29

curve25519-dalek 5.1.0, and the crates as one workspace.

- curve25519-dalek 5.1.0 (through vodozemac), for RUSTSEC-2026-0620: a scalar multiplication bug in 5.0.0's AVX-512 backend, which a CPU with AVX-512 IFMA would have run.
- Built in one Cargo workspace with the other vpsfort crates (one `Cargo.lock` and `target/` at the repository's root), so the dependencies they share are resolved and built once; nothing else the bot does changes.

## 0.3.4 - 2026-11-26

Dependency updates, url 2.5.9 for RUSTSEC-2026-0592.

- url 2.5.9, for RUSTSEC-2026-0592: `Url::origin()` on a URL nested in many `blob:` prefixes overflowed the stack and aborted the process. The bot's own code doesn't call it.
- The other dependencies are updated within their semver ranges (`cargo update`), pgp 0.21.1, hyper 1.13.0, prost 0.14.6, rustls-webpki 0.103.17 among them.

## 0.3.3 - 2026-11-11

Installer hardening, after vpsfort's audit of 2026-11-10.

- `deploy.sh`: the command pasted into the root shell refuses a staging copy holding anything but regular files. A link left there by the SSH user passed the hash check through its target, which could be changed before `install.sh` ran as root (found by vpsfort's thirteenth audit, 2026-11-10).
- `scripts/ci.sh`: `VPSFORT_MATRIX_BOT_SKIP_AUDIT=1` skips the licence check too, as its message says.

## 0.3.2 - 2026-11-08

Installer hardening, after vpsfort's audit of 2026-11-07.

- `install.sh` and the package's post-install step change the owner and mode of the bot's files (the state, the pseudonym key, `bot.log`, the admin's OpenPGP key) only when they are regular files with one name. The directory is the bot's user's to write in, so a link planted under one of those names made root change the owner and mode of whatever it pointed at (found by vpsfort's audit of 2026-11-07).
- vpsfort's next release names its messages `alert-<time>-<n>-<signature>.msg`; the bot's matching (`alert-*.msg`) is unchanged.

## 0.3.1 - 2026-11-06

Fixes.

- The package's question whether to replace `config.env` is asked on the terminal itself, so it shows under dnf too: dnf held it back with the install's output, and the install looked hung for the question's minute before keeping the config.
- vodozemac 0.11.2 (RUSTSEC-2026-0445, RUSTSEC-2026-0451): 0.11.1 left copies of Olm root and chain keys in freed memory after each ratchet step, and its cryptographic dependencies no longer zeroized their secrets. Someone able to read the bot's memory (a core dump, swapped-out pages) could have decrypted earlier messages of an Olm session.

## 0.3.0 - 2026-11-05

First public release.

- Delivers the daemon's alerts, digests and weekly abuse reports over Matrix, Olm/Megolm-encrypted with its own vodozemac client; OpenPGP files where encryption isn't available.
- Verified against matrix.org with Element X, the weekly report as an attachment.
- An overlong Ed25519 key is refused, not a panic; sanitizing repeats until nothing changes.
