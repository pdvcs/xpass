# xpass

A command-line password manager in the spirit of [pass](https://www.passwordstore.org/): one encrypted file per entry, a plain folder you can sync with Git, Syncthing or a cloud drive, and a short list of commands. xpass keeps that workflow and changes what's underneath.

**Why not just use pass?**

- **Names and structure are encrypted, not only contents.** With stock `pass`, anyone who sees your disk or sync folder can read `~/.password-store/shopping/merchant.gpg` and learn which services you use. In xpass the folder holds files named like `AEYJ5G377U7YDOON...`. (Extensions such as pass-tomb and pass-code can hide names, at the cost of a different workflow.)
- **Entries are authenticated, not just encrypted.** Encrypting to a public key does not prove who wrote a file, so xpass adds its own check on top of any backend: each entry carries a MAC that only holders of the store key can make, and is tied to its name, so someone with write access to the folder cannot plant or swap entries unnoticed, and a computer that has seen an entry notices when an old version is put back or a deleted one reappears.
- **A choice of backends.** Built-in [age](https://age-encryption.org) encryption (with a passphrase-protected key file and no GnuPG to install or configure), or your own **gpg**, including YubiKey and smartcards.
- **Built with developer malware in mind.** Package-manager malware (npm, PyPI) runs as you, and a password manager that stays unlocked for every process of your user does little against it. `xpass shell` unlocks one fresh terminal, and only commands started directly from that shell can use the key, so install scripts and other terminals still need your passphrase. It cannot stop code running inside that shell, but it is a much narrower exposure than a shared cache. See [the agent](docs/agent.md).
- **Works for a team.** Each member has their own private key and passphrase; the store is encrypted to everyone's public key and kept in sync over OneDrive, Dropbox, Syncthing or similar. Nobody shares a master password, and file names stay hidden from the sync provider. See [Using it as a team](#using-it-as-a-team).
- **Safer maintenance.** Several recipients per store, key rotation, and removing a recipient also replaces the store key. Writes are atomic and conflict-checked, so two computers editing at once report a conflict instead of losing a change. A password is never accepted as a command-line argument, so it stays out of your shell history.

## Features

- Encrypts entry **names and contents**; one file per entry, so syncing with Git, Syncthing or a cloud folder rarely conflicts
- Detects tampered, swapped, rolled-back and resurrected entries
- Built-in [age](https://age-encryption.org) encryption with a passphrase-protected **post-quantum** key (ML-KEM-768 + X25519), or **gpg** (including YubiKey and smartcards); older X25519 stores move over with [`xpass pq switch`](docs/user-guide.md#moving-to-post-quantum-keys)
- Profiles (`personal`, `work`), several recipients per store, key rotation
- **Shared team stores**: invite members with a one-time code (`team invite`, `join`, `team approve`); the store keeps its own member list, so every computer follows changes
- `show`, `pw` (password only), `generate`, `add`, `edit`, `set` (one field, or the notes), `cp`/`mv` (entries or whole folders), `find`, and clipboard copy that clears itself
- Optional **per-terminal unlock**, so you are not asked for the passphrase on every command, and an optional **passphrase window** (pinentry) instead of the terminal
- macOS and Linux (Windows builds, with fewer features; see [platform support](docs/user-guide.md#13-platform-support))

## Install

Needs Go 1.27.2 or newer.

```bash
go install github.com/pdvcs/xpass/cmd/xpass@latest
```

or from a checkout: `git clone https://github.com/pdvcs/xpass.git && cd xpass && make build`.

## Quick start

```bash
xpass init                                    # choose a passphrase; creates your key and an empty store
xpass add shopping/merchant -u john_doe      # type a password (hidden)
xpass generate work/chatapp -l 24             # or have one made up
xpass ls                                      # tree of your entries
xpass show -c shopping/merchant               # copy the password to the clipboard (cleared after 45 s)
xpass find chat                               # search by name
```

**Back up your key file and remember your passphrase.** Without both, your passwords cannot be recovered. `xpass init` tells you where the key is.

Try it without touching your real setup: `xpass -p sandbox init --dir ./sandbox`.

## Using it as a team

A store can have many members, so a team can share one store without sharing a password. Everyone's private key stays on their own computer; only the encrypted store folder is synced, and the member list travels inside it.

```bash
xpass -p acme init -d ~/Dropbox/Team       # the lead: create the store
xpass -p acme team invite Bob              # the lead: print a one-time 7-word code; send it to Bob privately
xpass -p acme join -d ~/Dropbox/Team       # Bob, once the folder has synced: type the code
xpass -p acme team approve                 # the lead: add Bob; Bob's join finishes after the next sync
```

Every member has the same power (there is no administrator), other members' computers follow additions and removals by themselves, and removing someone rotates the store key. The [team setup guide](docs/team-setup.md) walks through the whole process.

## Documentation

| | |
|---|---|
| **[User Guide](docs/user-guide.md)** | Everything: commands, entries and fields, profiles and the config file, multiple computers, recipients, backup, troubleshooting |
| [Team setup](docs/team-setup.md) | One store for several people, synced over OneDrive, Dropbox or Syncthing: keys, init, joining, adding and removing members |
| [Unlocking a terminal](docs/agent.md) | `xpass unlock` / `xpass shell`: how it works and what it does not stop |
| [Passphrase window](docs/pinentry.md) | Asking for the passphrase through pinentry |
| [Storage format and threat model](docs/format.md) | How names are hidden and entries authenticated, locking, key rotation, what is and is not protected |

## What it does and does not protect

It protects your entries from anyone who gets your disk, backups or sync folder, and detects someone with write access to that folder changing it. It does **not** fully protect against malware running as you (for example from npm or PyPI packages), though `xpass shell` in a fresh terminal narrows the exposure ([details](docs/agent.md)), and it cannot hide how many entries you have, their sizes, or when they change. Those limits are shared with `pass` and other file-based managers; [format.md](docs/format.md) has the full threat model and a [comparison with pass](docs/format.md#how-this-compares-with-pass).

## Development

```bash
make check     # gofmt check, go vet, go test ./...
make build     # builds ./xpass with version information
```

Code layout: `cmd/xpass` (main), `internal/cli` (the commands), `internal/store`, `internal/backend`, and small packages for the agent, pinentry, clipboard and so on. `CLAUDE.md` describes the architecture for contributors.
