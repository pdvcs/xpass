# xpass User Guide

xpass is a command-line password manager in the spirit of [pass](https://www.passwordstore.org/). Each password lives in its own encrypted file, like in `pass`, but the **file names are encrypted too** (stock `pass` leaves them readable; extensions such as pass-tomb and pass-code can hide them), so nobody who sees your disk or your sync folder can tell which services you have accounts with.

This guide covers everything you need to use it day to day. The deeper documents are:

| Document | Read it for |
|---|---|
| [team-setup.md](team-setup.md) | Setting up one store for several people, synced over OneDrive, Dropbox or Syncthing |
| [agent.md](agent.md) | Unlocking a terminal so you are not asked for the passphrase on every command |
| [pinentry.md](pinentry.md) | Asking for the passphrase in a separate window |
| [format.md](format.md) | The exact on-disk format and the threat model |

xpass is early software (pre-1.0). Back up your key and your store (see [Backup and recovery](#11-backup-and-recovery)).

---

## Contents

1. [Install](#1-install)
2. [Your first store](#2-your-first-store)
3. [Concepts](#3-concepts)
4. [Everyday commands](#4-everyday-commands)
5. [What an entry looks like](#5-what-an-entry-looks-like)
6. [Profiles and the config file](#6-profiles-and-the-config-file)
7. [Keys, passphrases and unlocking](#7-keys-passphrases-and-unlocking)
8. [Using more than one computer](#8-using-more-than-one-computer)
9. [Changing who can decrypt](#9-changing-who-can-decrypt)
10. [Safety features](#10-safety-features)
11. [Backup and recovery](#11-backup-and-recovery)
12. [Troubleshooting](#12-troubleshooting)
13. [Platform support](#13-platform-support)
14. [Reference](#14-reference)

---

## 1. Install

You need Go 1.27.2 or newer.

```bash
go install github.com/pdvcs/xpass/cmd/xpass@latest
```

or build from a checkout:

```bash
git clone https://github.com/pdvcs/xpass.git
cd xpass
make build            # same as: go build -o xpass ./cmd/xpass
sudo mv xpass /usr/local/bin/     # optional
```

Check it works:

```bash
xpass version         # for example "xpass v0.1.0"
```

Optional helpers, depending on what you use:

| For | Install |
|---|---|
| The `gpg` backend | GnuPG (`brew install gnupg`, `apt install gnupg`) |
| Clipboard copy on Linux | `wl-clipboard` (Wayland) or `xclip`/`xsel` (X11). macOS and Windows need nothing |
| A passphrase window | A pinentry: `brew install pinentry-mac`, `apt install pinentry-gnome3` |

### Shell completion

```bash
xpass completion zsh  > "${fpath[1]}/_xpass"          # zsh
xpass completion bash > /etc/bash_completion.d/xpass  # bash (path varies)
xpass completion fish > ~/.config/fish/completions/xpass.fish
```

`xpass completion <shell> --help` explains each one.

---

## 2. Your first store

### Create it

```bash
xpass init
```

xpass asks you to choose a passphrase (at least 12 characters, entered twice), generates a new key, locks it with that passphrase, and creates an empty store:

```text
Choose a passphrase (at least 12 characters):
Repeat passphrase:
Initialized profile "default" at ~/.local/share/xpass/stores/default
Store key ID: 3f9a...

Your passphrase-protected key is at ~/Library/Application Support/xpass/keys/default.txt
Back up that file together with your passphrase. If either is lost, your passwords cannot be recovered.
Public key (safe to share): age1pq1...
```

The key is a post-quantum key (ML-KEM-768 combined with X25519), so its public key is long: about 2000 characters starting `age1pq1`. Copy it whole when you share it. Stores made by xpass before post-quantum keys use shorter `age1...` X25519 keys; see [Moving to post-quantum keys](#moving-to-post-quantum-keys).

> **Do this now:** copy the key file somewhere safe and make sure you will remember the passphrase. There is no recovery without both.

### Add passwords

```bash
xpass add shopping/merchant --username john_doe     # you type the password (hidden, twice)
xpass generate work/chatapp -l 24 -u j.doe@company.com # xpass makes one up
```

Names are free-form paths. The `/` makes them look like folders in `ls`, nothing more.

### Use them

```bash
xpass ls                              # your tree of entries
xpass show shopping/merchant          # print the entry
xpass show -c shopping/merchant       # copy the password to the clipboard (cleared after 45 seconds)
xpass pw shopping/merchant            # print only the password
xpass find shop                       # search by name
```

```text
$ xpass ls
Password Store (default)
├── shopping
│   └── merchant
└── work
    └── chatapp
```

On disk those entries are two files with names like `AEYJ5G377U7YDOON...`; nothing readable.

### Try it without touching your real setup

```bash
xpass -p sandbox init --dir ./sandbox
xpass -p sandbox generate my/test/password
xpass -p sandbox ls
```

A profile named `sandbox` with its store in `./sandbox`. Delete the folder and the profile's key file when you are done (see [Profiles](#6-profiles-and-the-config-file) for where the key lives).

---

## 3. Concepts

**Entry.** One secret, usually a password plus some notes, stored under a name like `work/chatapp`.

**Store.** All the entries of one profile: a folder of encrypted files plus one encrypted key file. Safe to sync or back up as it is.

**Profile.** A named, separate store with its own settings (`-p work`). Use one for personal and one for work, or one to try things out. Profile names use letters, digits, `.`, `_` and `-`, starting with a letter or digit.

**Backend.** What does the encryption:

| Backend | What it is | Choose it when |
|---|---|---|
| `age` (default) | Built into xpass. Your key is a file, locked with a passphrase | You want it to just work, on any platform |
| `gpg` | Runs your `gpg` | You already use GnuPG, or want the key on a smartcard such as a YubiKey |

**Recipient.** A public key that is allowed to decrypt. When xpass encrypts an entry it locks it so that only the holders of the recipients' private keys can open it. Usually you are the only recipient; you add more to share a store between your own computers or with someone else ([section 9](#9-changing-who-can-decrypt)).

**Key file.** For `age`, your private key, protected by your passphrase. Lives outside the store, in xpass's config directory.

**Store key.** A random secret inside the store (encrypted to the recipients) from which the file names and the tamper-proofing are derived. You never handle it; it matters only when you remove a recipient, because that replaces it.

**What is hidden and what is not.** Names, folders and contents are hidden. Visible to anyone with the folder: how many entries you have, how big each is (which roughly tracks password length), roughly how long each name is, and when entries change.

---

## 4. Everyday commands

Every command takes `-p PROFILE` (see [How a profile is chosen](#how-a-profile-is-chosen)). `xpass help COMMAND` shows the built-in help.

Anything that needs your key asks for the passphrase first, unless you have [unlocked the terminal](#unlocking-a-terminal).

### Paths

Entry names are paths such as `work/chatapp`. They must be non-empty UTF-8, at most **128 bytes**, with no control characters, no leading or trailing `/`, no `//`, and no `.` or `..` segments.

### add

Add an entry you type yourself. `insert` works as an alias, for people used to `pass insert`.

```bash
xpass add PATH [-u USERNAME] [--url URL] [-m] [-f]
```

- The password is typed **without echo and twice**. Spaces are kept.
- Pipe it in instead: `echo 'secret' | xpass add PATH`. The passphrase prompt still comes from the terminal.
- `-m`, `--multiline`: read free text until end of input (Ctrl+D) instead of a single password, for example backup codes.
- `-u`, `--username` and `--url` add `username:` and `url:` fields ([section 5](#5-what-an-entry-looks-like)). Values must be a single line.
- If the entry exists you are asked before it is replaced; `-f`, `--force` skips the question (and is needed when there is no terminal at all).

### generate

Make a random password, store it, and show it.

```bash
xpass generate PATH [-l LENGTH] [--no-symbols] [-u USERNAME] [--url URL] [-c] [-f]
```

- `-l`, `--length`: 1 to 1024, default 20.
- Characters: letters, digits and `!@#$%^&*()-_=+`. `--no-symbols` leaves out the symbols for sites that reject them.
- The password is shown only after it has been saved.
- `-c`, `--clip` copies it to the clipboard instead of printing it.
- Existing entries are protected as for `add`.

### show

```bash
xpass show PATH [--field NAME | --notes] [-c] [--clear-after SECONDS]
```

- Without options prints the whole entry: the password line, fields and notes.
- `--field NAME` prints one field's value (case-insensitive). `--field password` prints the first line.
- `--notes` prints only the notes ([section 5](#5-what-an-entry-looks-like)): every line after the first that is not a field. It fails with `no notes` if there are none, and cannot be combined with `--field` or `-c`.
- `-c`, `--clip` copies the password, or the field if you also give `--field`, to the clipboard instead of printing it, and clears the clipboard later.
- `--clear-after N`: seconds before the clipboard is cleared, default 45, `0` to leave it.

Clearing is done by a small background helper, and only if the clipboard still holds what xpass put there, so it never wipes something you copied afterwards. Clipboard history tools can still record the value.

### pw

```bash
xpass pw PATH [-c] [--clear-after SECONDS]
```

Prints only the password, the first line of the entry, with no fields or notes. `-c`, `--clip` copies it to the clipboard instead (same clearing as `show`). It is a shortcut for `show --field password`.

### run

Start a program with entries in its environment, without putting them in your shell.

```bash
xpass run -f app.env -- ./start-app
xpass run -F -- ./start-app
xpass run -e APP_DB_PASSWORD=foo-app-dev/db -- ./start-app
```

`export X="$(xpass pw path)"` leaves the secret in your shell, where every later program inherits it. `run` decrypts the entries and hands them to one program only. On Linux and macOS xpass is replaced by that program, so nothing of xpass (and no copy of the secrets) stays behind; on Windows xpass starts the program, waits, and passes its exit code through.

- The command goes after `--`; `run` refuses to start without it.
- `-f`, `--file FILE` reads a **mapping file** (see below). It can be repeated; a later file wins over an earlier one.
- `-e`, `--env NAME=path` gives one mapping on the command line (also `NAME=path#field`). It can be repeated and wins over files.
- `-F`, `--default-file` is shorthand for `-f ./.xpass.env`. It reads only that file in the **current directory** (parent directories are not searched) and fails if it is missing.
- `--clean-env` starts the program with an empty environment plus the mapped variables, instead of your current environment.

**`run` never looks for a mapping file by itself.** Running a command in a checkout you do not trust must not decide which secrets get decrypted, so a `.xpass.env` is only read when you pass `-F` (or `-f`). With no `-f`, `-F` or `-e`, `run` fails with `nothing to inject`. If you want it short, use an alias such as `alias xr='xpass run -F --'`.

**The mapping file** has one `NAME=path` per line. It holds paths only, never secrets, so it is safe to commit and share:

```text
# app.env
APP_CSRF_SECRET=foo-app-dev/csrf-secret
APP_DB_PASSWORD=foo-app-dev/db
APP_DB_USER=foo-app-dev/db#username
```

- `NAME=path` uses the entry's password (the first line), as `pw` does. `NAME=path#field` uses one `key: value` field (for example `#username`).
- Blank lines and lines starting with `#` are ignored. Everything after the first `=` is the path: there is no quoting and no variable expansion. Because `#` starts the field name, a path containing `#` cannot be used here.
- `NAME` must be a valid environment variable name (letters, digits and `_`, not starting with a digit). Using the same name twice in one file is an error.

**Behaviour.** Every entry is decrypted before the program starts. If one is missing or unreadable, or lacks the field, nothing is run and the message names the variable and entry (never a value). A value containing a newline or NUL is refused. Variables you map replace existing ones of the same name. An unlocked terminal ([Unlocking a terminal](#unlocking-a-terminal)) means repeated runs do not ask for the passphrase again.

Keep in mind that a running program's environment can be read by other processes of your user (for example through `/proc` on Linux), and the program can pass it on to its own children.

### ls and find

```bash
xpass ls
xpass find TERM... [--tree]
```

- `ls` prints the tree.
- `find` lists entries whose path contains **every** term, ignoring case, one path per line (or as a tree with `--tree`). It searches **names only**; it never decrypts entry contents. It exits with status 1 and prints `no entries match "..."` when there is nothing to show.

Both mention objects they could not read, and entries this computer saw earlier that are gone ([section 12](#12-troubleshooting)).

### edit

Open an entry in your editor.

```bash
xpass edit PATH
```

- Uses `$VISUAL`, then `$EDITOR`, then `vim` or `vi` (Notepad on Windows). The command is split on spaces; quoting is not supported (`EDITOR="code --wait"` works).
- If the entry does not exist it is created.
- The text is written to a private temporary file with a neutral name (`entry.txt`, in `/dev/shm` on Linux) and wiped afterwards. vim and nvim run with no swap, backup, undo or viminfo files; **other editors may keep their own copies**, so check their settings.
- Nothing is saved if you made no change, if the result is empty (use `rm` to delete), or if the editor fails. If someone else changed the entry while you were editing, the save is refused and you edit again.

### set

Change one field without opening an editor.

```bash
xpass set PATH FIELD [VALUE]       # set or replace a field
xpass set PATH FIELD --delete      # remove a field
xpass set PATH password            # replace the password (first line)
xpass set PATH --notes < file      # replace all the notes, read from stdin
xpass set PATH --notes --delete    # remove the notes
```

- Leave `VALUE` out and xpass asks for it (hidden, twice) or reads one line from a pipe. That keeps it out of your shell history.
- The **password is never accepted as an argument**.
- Everything else in the entry, notes included, stays exactly as it was (except with `--notes`, see below). Setting the value it already has changes nothing.
- The entry must already exist; use `add` to create it.

**Notes.** With `--notes`, `set` works on the notes as a whole: they are read from stdin (type them and press Ctrl+D, or redirect a file), replace all existing notes, and are placed at the end of the entry after the fields. Fields and the password are untouched. Blank lines and indentation are kept; blank lines at the start and end are dropped. No line of the notes may look like a field (`key: value`), because it would then be read back as a field, not as a note; xpass refuses such notes and tells you which line. `--notes --delete` removes the notes.

### rm

```bash
xpass rm PATH [-f]
```

Asks for confirmation (`-f` to skip). There is no trash.

### cp and mv

```bash
xpass cp SOURCE DESTINATION [-f]
xpass mv SOURCE DESTINATION [-f]
```

`SOURCE` can be one entry **or a prefix**: `mv work archive/work` moves `work`, `work/mail`, `work/vpn/main` and everything else below `work/` to the same places below `archive/work/`. (`workshop/x` is not below `work/`.)

- Existing destination entries are only overwritten after you confirm (or with `-f`).
- All destinations are written before any source is removed, so an interruption can leave duplicates but never loses an entry.
- You cannot copy or move something into itself, and every new name must be valid.

### Unlocking a terminal

```bash
xpass shell            # start a new shell that stays unlocked until you exit it
xpass unlock           # or unlock the current shell
xpass status           # unlocked? until when?
xpass lock             # lock again   (lock --all: every terminal of yours)
```

Options for `unlock` and `shell`: `--for DURATION` (lock after this long unused, default `10m`) and `--max DURATION` (lock after this long however much it is used, default `1h`).

A background agent holds the unlocked key and serves **only commands started directly by that shell**. Scripts run by npm, make or cron, and other terminals, are refused and fall back to asking for the passphrase. This is aimed at malware from npm, PyPI and similar packages, which runs as you and tends to hit developers; it cannot be stopped outright, but a fresh `xpass shell` window keeps it away from your unlocked key. For the best isolation run `xpass shell` in a fresh terminal, use it only for passwords, and close it when you are done. What this does and does not stop is spelled out in [agent.md](agent.md). macOS and Linux only; `age` profiles only (gpg has `gpg-agent`).

### Maintenance commands

| Command | Purpose |
|---|---|
| `xpass team [invite\|approve\|invites\|remove\|accept]` | Share a store: invite people with a one-time code, approve and remove them ([Teams](#teams-invites-and-the-member-list)) |
| `xpass recipients [add\|remove ...]` | List or change who can decrypt ([section 9](#9-changing-who-can-decrypt)) |
| `xpass rekey` | Replace the store key and re-encrypt everything |
| `xpass passwd` | Change the passphrase of the profile's key file ([section 7](#changing-the-passphrase)) |
| `xpass pq status\|keygen\|switch\|adopt` | Move a store from X25519 to post-quantum keys ([Moving to post-quantum keys](#moving-to-post-quantum-keys)) |
| `xpass prune` | Delete leftover objects whose names cannot be read (asks first) |
| `xpass trust-current PATH... \| --all` | Accept an entry that looks rolled back ([section 10](#10-safety-features)) |
| `xpass version`, `xpass --version` | Print the version |

### How a profile is chosen

1. `-p NAME` if given.
2. Otherwise `default_profile` from the config file.
3. Otherwise the only profile, if exactly one exists.
4. Otherwise `default`.

`init`, `keygen` and `join` are stricter: they use `-p NAME` or `default`, never an existing profile, so they cannot overwrite one by accident. (`pq keygen` works on an existing profile and chooses it like any other command.)

### Which profile am I using?

```console
$ xpass info
Profile          default (the only profile in the config)
Config           ~/Library/Application Support/xpass/config.toml
Backend          age
Recipients       3f9a-b271-0c5d-e8a4-17f2  age1pq1sewrnawg...k8dpk2
Key type         post-quantum (ML-KEM-768 + X25519)
Store            /home/me/passwords (14 objects)
Store key        a505b8220dd0002b7b31c6d5241b538f (pinned on this computer)
Key file         ~/Library/Application Support/xpass/keys/default.txt (passphrase-protected)
State file       ~/Library/Application Support/xpass/state/default.json
Prompt           terminal
Unlocked         no
Other profiles   none
```

`xpass info` shows the profile that commands would use and why (each recipient is shown as its [fingerprint](#fingerprints) and an abbreviated key; `xpass recipients` prints the keys in full), and where its config, key file, local state and store are. It decrypts nothing and never asks for a passphrase. `xpass info --check` also opens the store (so it asks for the passphrase, unless the terminal is [unlocked](#unlocking-a-terminal)), confirms the store key matches the recorded `key_id`, and counts entries, unreadable objects and entries that went missing. Run it first when something looks wrong.

`info` also checks the `recipients` list in `config.toml`: a key that is not valid (a changed, missing or extra character fails the key's checksum) or a mix of post-quantum and X25519 keys is shown as a `Problem` row. `xpass recipients` prints the same problems as warnings.

`info --check` ends with a line saying whether the key in your key file is one the store encrypts to, with its fingerprint, and warns if none is (entries written from this computer would then be unreadable with your key). It uses the key that opening the store has just unlocked, so it asks nothing more; in a terminal [unlocked](#unlocking-a-terminal) with `xpass unlock` the key is not loaded here, and the line says it was not checked.

### What do I need to back up?

```console
$ xpass info --backup
Back up (profile: default)
Must keep
  Key file     ~/.config/xpass/keys/default.txt           1.2 KiB, passphrase-protected
  Store        /home/me/passwords                         14 objects, 61.0 KiB
  Passphrase   not stored anywhere: keep it apart from the key file

Keep if present
  Old key      ~/.config/xpass/keys/default.x25519-retired.txt   opens backups made before the move to post-quantum keys; 1.2 KiB, passphrase-protected

Optional
  Config       ~/.config/xpass/config.toml                412 B, saves re-typing the profile settings

Not needed   state/default.json, and invites or join files in state/: local to this computer
```

`xpass info --backup` lists the files that matter for the profile, with their sizes, and says so if the key file or the store is missing, or if the key file has no passphrase. Like plain `info`, it decrypts nothing and never asks for a passphrase. `--all-profiles` covers every profile instead of just the active one. See [Backup and recovery](#11-backup-and-recovery) for what each item is for.

`--paths` prints only the paths, one per line, for tools that read a file list:

```bash
xpass info --backup --paths=key   | tar -czf xpass-key.tgz -T -      # key files
xpass info --backup --paths=store | tar -czf xpass-store.tgz -T -    # the store folder
xpass info --backup --paths       | tar -czf xpass-all.tgz -T -      # everything, including config.toml
```

- The selector is `key` (the key file, plus the old and pending keys if they exist), `store`, `config`, or nothing for all three. Write it as `--paths=key`, with the `=`.
- Keeping the key and the store in separate archives, in separate places, is better than one archive: a leaked store archive then holds nothing that opens it.
- `--paths` **fails, and prints no paths**, if a key file it would list is missing, unreadable or not protected by a passphrase (run [`xpass passwd`](#changing-the-passphrase) to add one), and if the store is missing. A backup that silently lacks the key is worse than none. `--paths=store` and `--paths=config` are not affected by the state of the key.
- `tar` removes the leading `/`, so extract with `-C /` to put the files back in the same place, or into a scratch folder if the other computer's paths differ.
- `scripts/backup.sh [-p PROFILE]` in the repository does this for you: it shows the report, asks about the key, the store and the config in turn, and writes a separate timestamped `.tgz` for each into the current directory.
- A `gpg` profile has no key file: `xpass` prints a note on stderr and you back up your GnuPG key as usual.

---

## 5. What an entry looks like

An entry is plain text:

```text
hunter2
username: bob
url: https://bank.example/login
Memorable word: blue
Backup codes are in the safe.
```

- **Line 1 is the password**, always.
- A **field** is a later line of the form `key: value`. The key is a letter followed by letters, digits, `_` or `-` (no spaces), and the colon must be followed by a space. Keys are case-insensitive; if a key appears twice, the first one counts.
- Everything else is a **note**. In the example above, `username` and `url` are fields, while `Memorable word: blue` is a note, because a key cannot contain a space (`memorable: blue` would be a field). Lines such as `https://example.com` or `username:bob` (no space after the colon) are notes too.

xpass never rewrites notes except when you ask: `set` and `edit` leave them as they were, `show --notes` prints just the notes, and `set --notes` replaces them as a block.

Fields are what `--field`, `set`, `--username` and `--url` work with:

```bash
xpass show bank --field username
xpass show bank --field url -c        # copy it
xpass set  bank username alice
```

---

## 6. Profiles and the config file

### Where things live

| What | Where |
|---|---|
| Config file | `config.toml` in the config directory |
| Key files | `keys/<profile>.txt` in the config directory |
| Local state | `state/<profile>.json` in the config directory |
| Stores | `<data home>/xpass/stores/<profile>` unless you chose `--dir` |

The **config directory** is `~/Library/Application Support/xpass` on macOS, `$XDG_CONFIG_HOME/xpass` (default `~/.config/xpass`) on Linux, and `%AppData%\xpass` on Windows. The **data home** is `$XDG_DATA_HOME` or `~/.local/share` on macOS and Linux, and `%LocalAppData%` on Windows.

`xpass info` prints these paths for the profile you are using.

Only the store (the data directory) is meant to be synced or copied around. Keys and state stay on the computer.

### Creating profiles

```bash
xpass init                                   # profile "default", age, new key
xpass -p work init -d ~/work-passwords       # another profile, in a folder you choose
xpass -p work init -b gpg you@example.com    # a gpg profile (recipients are required)
xpass init age1pq1...                        # use an age key you already have
xpass -p work keygen                         # only make a key, no store yet
xpass -p work join -d ~/Sync/work age1pq1... age1pq1...   # connect to a store that already exists
```

- `-b`, `--backend` is `age` (the default) or `gpg`. `-b gpg` needs at least one recipient: a key ID or email address.
- With an `age1pq1...` recipient xpass does **not** create a key. Put the matching identity (either the plain output of `age-keygen`, which makes post-quantum keys by default from age 1.4 on, or a passphrase-protected file) at the key path `init` prints.
- New stores and new recipients must use **post-quantum** age keys (`age1pq1...`). X25519 keys (`age1...` without `pq1`) are refused: they are no longer considered safe for long-term secrecy. Existing X25519 stores keep working until you move them ([Moving to post-quantum keys](#moving-to-post-quantum-keys)).
- `--dir` accepts `~` and `~/path`.
- `keygen` creates the passphrase-protected key for the profile name (`keys/<profile>.txt`) and prints its public key (`age1pq1...`), without creating a store or a profile. It refuses to overwrite an existing key file. Use it when someone else will create the store, or to get a public key to hand out; then use `init` (if you create the store) or `join` (if it already exists) with the same `-p` name. If the key file is already there, `init` with recipients uses it and says so.
- `join RECIPIENT... --dir DIR` creates a profile for a store that already exists, such as a synced folder. List every recipient of the store, your own public key included. It opens the store once (asking for your passphrase) to check that your key is in the list and can decrypt, then writes the profile with the store key's ID (`key_id`) and prints it. Compare that ID with the one `init` printed for the store's creator: if they differ, you are looking at a different store. It fails, and creates no profile, if there is no store at `DIR` yet (a sync may still be running), if your key is not in the list, or if the store cannot be opened with your key. `-b gpg` works the same way without the key file steps. `join` also accepts the `age1...` keys of a store that has not been moved to post-quantum keys yet, as long as your key file holds the matching key.
- `init` refuses when the profile, the target folder's store, or the key file already exist, and cleans up if anything fails.

### The config file

You can edit `config.toml` by hand. xpass rewrites it atomically and locks it, so several xpass processes do not lose each other's changes.

```toml
version = 1                     # 2 once a profile uses post-quantum keys
default_profile = "work"        # used when -p is not given
prompt = "terminal"             # terminal | auto | pinentry   (see pinentry.md)
pinentry_program = ""           # optional path to a pinentry

[profiles.default]
backend    = "age"                              # age | gpg
recipients = ["age1pq1..."]                     # age public keys, or gpg key IDs / emails
data_dir   = "/Users/you/.local/share/xpass/stores/default"

[profiles.work]
backend     = "gpg"
recipients  = ["you@work.example"]
data_dir    = "~/work-passwords"                # ~ and ~/... are expanded
gpg_program = "/opt/homebrew/bin/gpg"           # optional: which gpg to run

# Written by xpass, normally left alone:
# key_id      = "..."   fingerprint of the store key, recorded on first use
# next_key_id = "..."   present only while a key rotation is in progress
# roster_gen  = 3       newest change of the store's member list seen here; an older key file is refused
```

`recipients` is this computer's copy of the store's member list. Stores made by current xpass keep the list inside their encrypted key file, and xpass updates the copy here whenever it changes (see [Keeping computers consistent](#keeping-computers-consistent)).

A `config.toml` written by a newer xpass (`version` higher than this one understands) is refused rather than misread. xpass writes `version = 2` once any age profile has post-quantum recipients, because xpass releases from before post-quantum keys cannot encrypt to them; they then stop with that message instead of failing in a confusing way. Upgrade xpass on every computer that uses the config. A broken file makes commands fail with a message naming the file; `xpass version` and `help` still work.

---

## 7. Keys, passphrases and unlocking

### The key file

With `age`, `init` creates a post-quantum private key (ML-KEM-768 + X25519) and stores it **encrypted with your passphrase** (scrypt) in `keys/<profile>.txt`. Each time xpass needs to decrypt it asks for the passphrase, decrypts the key in memory, and forgets it when the command ends. Details:

- The passphrase must be at least 12 characters when you set it. The key file can be copied around, so a short one could be guessed offline. Use a long phrase.
- xpass does **not** store the key in the OS keychain or behind Touch ID, on purpose: anything in the keychain that the OS hands out silently can be read silently by any program running as you.
- You can use a key you made with `age-keygen`: see [Creating profiles](#creating-profiles).
- While a store is being moved to post-quantum keys, the key file holds the old and the new key together, and two more files appear next to it: `keys/<profile>.pq-pending.txt` and `keys/<profile>.x25519-retired.txt`. See [Moving to post-quantum keys](#moving-to-post-quantum-keys).

### Changing the passphrase

```bash
xpass passwd
```

It asks for the current passphrase, then the new one (at least 12 characters, twice), and re-encrypts the key file with it. The key inside stays the same, so the store, its entries and the other recipients are not affected and nothing is re-encrypted; the decrypted key is held only in memory. Key files left by a [move to post-quantum keys](#moving-to-post-quantum-keys) (`.pq-pending.txt`, `.x25519-retired.txt`) are changed too. A plain `age-keygen` key file gets a passphrase. Terminals that are already unlocked keep working until they lock.

Copies of the key file made before (backups, a copy on another computer) still open with the **old** passphrase: replace them with the new file. If the old passphrase and a copy of the key file may both have leaked, a new passphrase does not help, because the key itself is exposed. Replace the key instead: make a new one with `xpass -p NEW keygen`, run `xpass recipients add` with its public key and then `xpass recipients remove` with the old one (which also replaces the store key), and move `keys/NEW.txt` into place as the profile's key file. On a store that still uses X25519 keys, `xpass pq switch` does this for you: it makes a new key and replaces the store key.

For a gpg profile, use `gpg --change-passphrase KEY-ID`.

### Not typing the passphrase every time

Use `xpass shell` or `xpass unlock` ([section 4](#unlocking-a-terminal), [agent.md](agent.md)).

### Typing it somewhere safer than the terminal

Set `prompt = "pinentry"` in `config.toml` and passphrases are asked for in a separate window (`pinentry-mac`, GNOME, Qt, ...) whose text says exactly which command wants it. Programs in your terminal cannot read what you type or imitate the prompt. `auto` falls back to the terminal when there is no desktop. See [pinentry.md](pinentry.md).

### Using gpg

```bash
xpass init -b gpg you@example.com
```

xpass runs your `gpg`, so `gpg-agent`, pinentry and smartcards behave as you have configured them (`default-cache-ttl` and `max-cache-ttl` in `gpg-agent.conf` control how long the key stays unlocked).

- Recipients you list are trusted (`--trust-model always`): keys you imported but never signed work.
- To use a particular binary, set `gpg_program` on the profile.
- For the strongest setup keep the decryption subkey on a YubiKey with a touch policy (`ykman openpgp keys set-touch dec on`). Every command decrypts twice (the store key, then the entry), so the `cached` touch policy is more pleasant than `on`.
- On macOS, `pinentry-mac` can offer to save the passphrase in the Keychain. Leave that off: a saved passphrase lets any program running as you decrypt without asking.
- Protection against tampered files works the same as with `age`.

---

## 8. Using more than one computer

### Syncing the store

The store is a plain folder (`data_dir`). Put it in iCloud Drive, Dropbox, Syncthing or a Git repository, or copy it by hand. Because every entry is its own file with a stable name, two computers editing *different* entries never conflict.

- Ignore `.xpass.lock` and `.xpass.write.lock` in the folder; they are empty lock files.
- Do not sync the config directory. It holds your key file and per-computer state.
- If a sync tool makes a "conflicted copy" of an entry, the copy has a name xpass cannot read: `ls` warns about it. Decide which version to keep, then run `xpass prune` to delete the unreadable one.
- xpass's locking is local to one computer. Two computers writing the same entry at the same time is up to your sync tool; xpass will catch any rolled-back or substituted version later ([section 10](#10-safety-features)).

### Adding a second computer

You have two choices.

**A. Copy the same key (simplest).** The key file is protected by your passphrase, so copying it is fine.

1. Copy the store folder to the new computer.
2. Copy `keys/<profile>.txt` into the new computer's config directory, under `keys/`.
3. Create `config.toml` there:

   ```toml
   version = 1

   [profiles.default]
   backend    = "age"
   recipients = ["age1pq1..."]         # your public key, as printed by init, or see `xpass recipients`
   data_dir   = "/path/to/the/copied/store"
   ```

4. `xpass ls` and enter the same passphrase.

**B. Give each computer its own key (recommended).** Then you can later cut off one computer without changing keys everywhere ([section 9](#9-changing-who-can-decrypt)). An invite code does it without copying public keys around:

1. On the **first** computer:

   ```bash
   xpass team invite laptop
   ```

   It prints a code of 7 words, usable once within 24 hours.
2. Get the store folder to the new computer (sync or copy).
3. On the **new** computer, connect to it and type the code when asked:

   ```bash
   xpass join --dir /path/to/the/synced/store
   ```

   It creates the new computer's key (choose a passphrase) and asks to join, then waits.
4. On the first computer, run `xpass team approve`. Once the folder has synced, `join` on the new computer finishes by itself.

[Teams: invites and the member list](#teams-invites-and-the-member-list) has the details. Without an invite it takes four steps:

1. On the **new** computer, make a key:

   ```bash
   xpass keygen
   ```

   Note the `Public key (safe to share): age1pq1...` it prints.
2. On the **first** computer, let that key decrypt:

   ```bash
   xpass recipients add age1pq1...     # the new computer's public key
   ```

3. Get the store folder to the new computer (sync or copy), after step 2 has finished.
4. On the new computer, connect to it, listing every recipient of the store (including the new public key):

   ```bash
   xpass join --dir /path/to/the/synced/store age1pq1...FIRST age1pq1...NEW
   ```

   It asks for the new computer's own passphrase, records the store key's fingerprint (`key_id`) in `config.toml`, and prints it.

### Keeping computers consistent

The store keeps its own member list, inside its encrypted key file, so only someone who can open the store can change it. Every command reads it, encrypts what it writes to everyone on it, and brings the computer's copy in `config.toml` up to date. After a change on one computer, the next command on each other computer prints, for example:

```text
Team change in profile "team": + laptop (7c01-52de-98ab-3f64-e0b1  age1pq1qq8x7k...3hd0aq)
```

- **Added a recipient:** nothing to do on the other computers.
- **Removed a recipient:** that replaced the store key. The other computers take over the new key on their own, because the new key file carries the old key and so shows it was made by someone who held it. If the new list also adds someone this computer has not seen, it asks first (without a terminal it stops and tells you to run `xpass team accept`).
- A key file that cannot show this, or a member list older than one this computer has already seen, is refused: someone with access to the folder may have replaced it.

Stores made before xpass kept a member list work as before until their members next change: the first `recipients add`, `recipients remove`, `rekey` or `team approve` asks once and then upgrades the key file. xpass releases from before member lists cannot open an upgraded store, so update xpass on every computer first. On such a store, until it is upgraded, run `xpass recipients add NEWKEY` on every computer after an addition, and after a removal edit `config.toml`: delete the `key_id = ...` line of the profile and the removed key from `recipients`. **Only do that when you expect a rotation**; the same message is what a swapped key file causes.

---

## 9. Changing who can decrypt

```bash
xpass recipients                       # list, as full public keys (--fingerprints for short ones)
xpass recipients add RECIPIENT...      # let them decrypt everything (--name NAME labels one in `xpass team`)
xpass recipients remove RECIPIENT...   # stop encrypting to them, and rotate the store key
xpass rekey                            # rotate the store key, same recipients
xpass prune                            # clear leftovers of an interrupted change
```

### Fingerprints

A post-quantum public key is about 1,900 characters, so `xpass info`, `xpass team`, the `Team change` notice and `xpass recipients --fingerprints` show each one as a fingerprint such as `3f9a-b271-0c5d-e8a4-17f2`, followed by the key's first and last characters. Everyone who has the same key sees the same fingerprint, so you can read it out or compare it in a chat to check that a key was not swapped on its way to you. `xpass join` prints the new member's fingerprint and `xpass team approve` asks about the same one, so the two people can compare before the member is added. It is the first 10 bytes of the SHA-256 of the public key (with a fixed label), and it cannot be used in place of the key: commands such as `recipients add` still need the full key. `xpass recipients` without the flag prints the full keys, one per line, so its output can be piped or pasted. `gpg` recipients are already short and are shown as they are.

`recipients add` re-encrypts every entry for the larger list. Names do not change.

`recipients remove` re-encrypts every entry for the smaller list **and replaces the store key**, which changes every entry's file name and authentication key. The removed party then cannot read anything written from now on and cannot forge entries, even if they kept an old copy of the key file. They **can** still read any copy of the store they already have (a backup, sync history), so change the passwords that matter. Because every file name changes, sync tools will see the whole store replaced.

Safeguards:

- Everything is read and checked first; if any entry is damaged nothing is changed.
- A change that would leave **you** unable to decrypt is refused.
- Changes apply to the member list in the store as it is now, so a member added on another computer is never dropped because this computer had not seen them yet.
- There is a single commit point. If the process is interrupted, either the old state or the complete new state is in place; run the same command again, and `xpass prune` to clear leftovers.
- Every one of these asks for confirmation (`-f` to skip), and they wait for other xpass commands on the store to finish. An open `edit` session counts, and you are told if one is holding things up.

`age` recipients must be post-quantum public keys (`age1pq1...`). For gpg, use key IDs or email addresses. A store that still uses X25519 keys must be moved before it can get new recipients (next section); `recipients remove` and `rekey` keep working on it.

### Teams: invites and the member list

```bash
xpass team                              # list the members
xpass team invite NAME [--expires 24h]  # make a one-time code for someone to join
xpass team invites [--cancel NAME]      # invites made on this computer, or withdraw one
xpass team approve [-f]                 # add the people who answered
xpass team remove NAME|KEY... [-f]      # remove members (rotates the store key)
xpass team accept                       # review a change that needs your confirmation
xpass join -d DIR [--no-wait]           # on the new member's computer, with the code
```

Members can carry a name: `init --name NAME` names your own key when you create a store, `recipients add --name NAME` names a key you add, and invites name the person invited.

**Inviting someone.** `xpass team invite Bob` prints a code of 7 words, such as `orbit-lemon-acid-tower-fringe-valve-hobby`. It is usable once, until it expires (24 hours by default; `--expires` from `1m` to `168h`). Send it to Bob privately, for example in a direct message or on a call.

Once the store folder has synced to Bob's computer, Bob runs `xpass -p acme join -d ~/Dropbox/Team` and types the code. Separators can be spaces, `-`, `.` or `,`, case does not matter, and the first 4 letters of each word are enough. A built-in check catches typos. If the profile has no key yet, `join` creates one (Bob chooses its passphrase). It leaves a request in the folder and waits: Ctrl-C stops it, and running the same command later continues without the code. With `--no-wait` it asks and stops at once.

You run `xpass team approve`. It shows each answer as `Add Bob (age1pq1...xyz8)?`; Bob's `join` printed the same key, so you can compare them if you like. After you confirm, Bob can read every entry. When the folder has synced, Bob's `join` finishes: it checks that the store is the one the invite was made for, so nobody compares key IDs by hand, then creates the profile. Every other member's computer picks up the new member by itself.

If a code was answered from two different keys, it was seen by someone else: `approve` withdraws the invite, adds nobody for it and says so. Make a new one and send it more privately. The code and the folder are both needed to answer, so whoever sees the code must also be able to read the shared folder.

**Removing someone.** `xpass team remove Bob` (by name, as `xpass team` lists it, or by public key) works like `recipients remove`: it rotates the store key, and the other members' computers take over the new key on their own. Also take away their access to the shared folder.

Invites need the `age` backend.

### Moving to post-quantum keys

**Why.** Stores made by xpass before post-quantum keys are encrypted to X25519 age keys. In December 2026 the NSA advised an immediate move to post-quantum cryptography and flagged elliptic-curve keys like these, and age itself now says X25519 keys are no longer sufficient for long-term secrecy ([age-encryption.org/pq-warning](https://age-encryption.org/pq-warning)). Encrypted copies of a store (sync folders, Git history, backups) can be kept now and decrypted later, so a password store should move. Everything else in xpass (the passphrase protection of the key file, and the store's own AES-256 and HMAC-SHA256 layer) is unaffected.

An X25519 profile prints `warning: profile "X" uses X25519 keys, which are no longer considered safe for long-term secrecy` on every command until it is moved, and `xpass info` shows its key type. Upgrade xpass on **every** computer that uses the store before you start.

```bash
xpass pq status                  # where this profile stands, and the next step (asks nothing)
xpass pq keygen                  # add a post-quantum key next to the current one
xpass pq switch [RECIPIENT...]   # re-encrypt the store for post-quantum keys only
xpass pq adopt RECIPIENT...      # on the other computers, after a switch
```

**Only you, on one computer.** Run

```bash
xpass pq switch
```

It asks for your passphrase once, adds a post-quantum key to your key file, rotates the store key and re-encrypts every entry for the new key, and then removes the old key from the key file. It prints the new store key ID. `-f`, `--force` skips the confirmation.

**Several computers or people.** age cannot encrypt one file to both kinds of key, so the store moves all at once, after everyone has a post-quantum key:

1. On **each** computer that has its own key: `xpass pq keygen`. It adds a post-quantum key to the key file, protected by the same passphrase, and prints its `Public key (safe to share): age1pq1...`. Nothing else changes: the store keeps working with the old key. Running it again just prints the key.
2. On **one** computer: `xpass pq switch` with the post-quantum public keys of everyone who should keep access, your own included:

   ```bash
   xpass pq switch age1pq1...MINE age1pq1...LAPTOP age1pq1...BOB
   ```

   Anyone without a key in the list loses access; you are warned and asked first. Note the `Store key ID` it prints.
3. On **every other** computer: `xpass pq adopt` with the same list.

   ```bash
   xpass pq adopt age1pq1...MINE age1pq1...LAPTOP age1pq1...BOB
   ```

   It checks that the store has been switched and opens with this computer's post-quantum key, shows the new store key ID and asks whether it matches the one the switch printed (or pass `--key-id ID` to check without a terminal), then records the new recipients and key ID and removes the old key from the key file. Until a computer has run `adopt`, its commands stop with a message pointing to it, so it cannot write anything the others cannot read.

A computer that missed step 1 runs `xpass pq adopt` anyway: it gets a new post-quantum key and prints it. Someone who has switched runs `xpass recipients add` with that key, then the computer runs `adopt` again with the key added to the list.

**If something is interrupted,** run the same command again. `switch` and `adopt` are safe to repeat, and `xpass pq status` says what is left. Until the store's key file is replaced (the single commit point described in [section 9](#9-changing-who-can-decrypt)), the old store is intact. During the whole move your key file holds both keys, so it opens the store before and after the switch.

**Unlocked terminals** are locked by `pq keygen`, `switch` and `adopt`, because they hold only the old key. Unlock again afterwards.

**What the move cannot fix.** Copies of the store made before the switch (backups, sync or Git history, a removed recipient's copy) stay encrypted to the old X25519 keys. If the store has ever been somewhere you do not fully trust, change the passwords that matter most after the switch. The switch rotates the store key, so an old copy does not help anyone read or forge new entries.

**The old key** is kept, still protected by your passphrase, as `keys/<profile>.x25519-retired.txt`, so you can still open old backups (for example by putting it back temporarily as the key file of a separate profile that points at the restored backup). Once you no longer need old backups, delete it. If it is ever leaked together with your passphrase, it opens only the old copies.

**gpg profiles** are not changed by these commands (`xpass pq status` explains). A Curve25519 (`cv25519`) gpg encryption key, the default in recent GnuPG, is exposed in the same way as age X25519 keys; RSA keys of 3072 bits or more are a reasonable interim choice. Check yours with `gpg --list-keys`. Newer GnuPG releases are adding post-quantum (ML-KEM) keys; check the GnuPG documentation for your version before relying on them.

---

## 10. Safety features

You do not have to do anything to get these; this is what to expect.

**Tamper detection.** Every entry is authenticated together with its name. Someone with write access to your synced folder cannot swap two entries, plant a new one, or edit one without xpass noticing. You get `entry failed its integrity check` instead of a wrong password.

**Rollback detection.** Every entry also has a version counter, and each computer remembers (outside the synced folder) the newest version of each entry it has seen. If an older copy is put back, or a deleted entry reappears, xpass refuses it:

```text
bank: this version (1) is older than the newest this machine has seen (2). It may have been put back by someone with access to the store folder. If that is expected (for example you restored a backup), run `xpass trust-current bank`
```

Run `xpass trust-current PATH` to accept it on purpose (`--all` for everything, after confirmation). It only accepts authentic entries. This protects entries **this computer has seen before**; a computer that never read an entry cannot know it was swapped.

**Key pinning.** On first use each computer records the store key's fingerprint. If the key file in the store is later replaced, xpass refuses to continue, unless the new key file shows it was made by someone holding the old key (a member's rotation). An older member list put back is refused too.

**Crash safety.** Entries and the config are written to a temporary file and renamed into place, so an interruption leaves the old or the new content, never half of one.

**No accidental overwrites.** `add`, `generate`, `cp` and `mv` ask before replacing, `rm` asks before deleting, and writes fail if the entry changed under you.

**Concurrent use.** Several terminals can use a store at once. Maintenance (`recipients add/remove`, `rekey`) waits for them and keeps new ones out.

**Private files.** Keys and entries are created readable by you only. xpass warns if the store folder itself is open to other users.

**What none of this does:** protect against malware running as you with full access to your session, against someone who learns your passphrase and has your key file, or against what a removed recipient already copied. These limits are not specific to xpass: `pass` and other file-based password managers have them too, and some (such as detecting swapped or rolled-back entries) xpass narrows where `pass` does nothing. [format.md](format.md) has the full threat model and a [side-by-side comparison with pass](format.md#how-this-compares-with-pass).

---

## 11. Backup and recovery

What to keep (`xpass info --backup` lists these for your profile, see [What do I need to back up?](#what-do-i-need-to-back-up)):

1. **The key file** (`keys/<profile>.txt`) and **your passphrase**. Without both, the passwords cannot be recovered; there is no reset. Keep the passphrase somewhere other than the key file (memory, a sealed note).
2. **The store folder.** It is safe to back up anywhere: it contains nothing readable without the key.
3. `keys/<profile>.x25519-retired.txt` and `keys/<profile>.pq-pending.txt` if they exist, left by a [move to post-quantum keys](#moving-to-post-quantum-keys). The first opens backups made before the move; the second exists only until the move is finished.
4. Optionally `config.toml`, to save re-typing profile settings. It holds no secrets (public keys, paths and a fingerprint).

For `gpg` profiles, back up your GnuPG key the way you normally would.

To restore on a new computer, follow [Adding a second computer](#adding-a-second-computer), option A, with the backed-up key file and store.

If a rolled-back warning appears after you restore an older copy of the store, that is intended; accept it with `xpass trust-current --all`.

---

## 12. Troubleshooting

Messages are shown in part; look for the key words. `xpass info` (and `xpass info --check`) shows which profile is in use and where its files are, which answers many of them.

### Starting out

| Message | Meaning and fix |
|---|---|
| `profile "default" not found` | No such profile yet. Run `xpass init`, or pick one with `-p`. |
| `profile "X" already exists; use -p to choose another name` | `init` never overwrites. Use a new name. |
| `a store already exists at DIR; refusing to overwrite it` | That folder already holds a store. Choose another `--dir`. |
| `key file ... already exists` | A leftover key for that name. Move it away or use another profile name. |
| `a terminal is required to read the passphrase` | There is no terminal. Run it from one, or use `prompt = "pinentry"`. |
| `incorrect passphrase or corrupted key file` | Wrong passphrase, or the key file was damaged. After `xpass passwd`, older copies of the key file still need the old passphrase. |
| `the passphrase was changed, but not for every key file` (from `passwd`) | One of the migration key files uses a different passphrase; the warning names it. It still opens with its own old passphrase. |
| `age key file for profile "X" not found at ...` | The key is missing from `keys/`. Restore it from your backup. |

### While using a store

| Message | Meaning and fix |
|---|---|
| `entry not found` | No entry with that name. `xpass find` can help. |
| `entry failed its integrity check` | The file was changed, moved or not written by this store. Restore that entry from a backup. |
| `... older than the newest this machine has seen` / `... reappeared` | Rollback detection. If expected: `xpass trust-current PATH`. |
| `warning: N object(s) could not be read and were skipped` | Files in the store xpass cannot read: conflict copies, damaged files, leftovers of an interrupted rotation. Check, then `xpass prune`. |
| `warning: N entry seen before on this machine is no longer in the store` | It was deleted on another computer, or removed by someone with access to the folder. Shown once. |
| `X was changed by someone else in the meantime; nothing was written` | Another terminal or computer changed it. Run the command again. |
| `another xpass process is using this store (an edit session or a key change?)` | A maintenance command is waiting for, or blocked by, another xpass command. Finish or close the other one. |
| `warning: DIR is accessible by other users` | `chmod 700 DIR`. |
| `path is too long` / `path must not ...` | See [Paths](#paths). |
| `already exists; use --force to overwrite it` | There was no terminal to ask on. Add `--force`. |
| `this needs confirmation; use --force when there is no terminal` | Same, for `recipients`, `rekey`, `prune`, `team`. |

### Keys and recipients

| Message | Meaning and fix |
|---|---|
| `the store key in DIR does not match the one recorded for profile ...` | The key file in the store is not the one this computer pinned, and it does not show that it was made by someone who held that key. Rotations made by current xpass are taken over on their own, so treat this as tampering unless the store was re-created, or rotated by an older xpass ([section 8](#keeping-computers-consistent)). |
| `warning: the recipients of profile "X" in config.toml did not match the store's member list, and were replaced from it` | `config.toml` listed other recipients than the store's member list, and the list itself had not changed, so something edited the config (a typo, a script, an old copy put back). xpass used the store's list and fixed the config; the warning names any key that was not valid. Find out what changed the file. |
| `the recipients of profile "X" in config.toml are not valid` | The same damage on a store that has no member list of its own (see [section 8](#8-using-more-than-one-computer)), so xpass cannot repair it. Put back the correct public keys (a member's `xpass recipients` prints them) or restore `config.toml` from a backup. Nothing is changed until you do. |
| `Team change in profile "X": + Bob (...)` | Another member changed the member list. For your information; this computer is already up to date. |
| `the member list in DIR is older than one this computer has already seen` | An old copy of the key file was put back. Ask your team. If you restored a backup on purpose, delete `roster_gen` from the profile in `config.toml`. |
| `the store key ... was replaced and the new member list adds ...; run xpass team accept` | A rotation added someone this computer has not seen. Run `xpass team accept` in a terminal and check the change with your team. |
| `upgrades the store so that it carries its own member list` | A question asked once, on the first change of members of an older store. Update xpass on every computer first ([section 8](#keeping-computers-consistent)). |
| `there is no invite for this code` (from `join`) | A typo the check did not catch, the folder has not synced yet, or the invite was used, withdrawn or has expired. |
| `the invite code does not check out` | A word is mistyped or out of order. |
| `the code for X was used from more than one key, so it has leaked` (from `team approve`) | See [Teams](#teams-invites-and-the-member-list). Make a new invite. |
| `the store at DIR is not the one the invite was made for` (from `join`) | The folder's store is not the one the invite belongs to. Do not use it; tell the member who invited you. |
| `the invite expired ... before you were added` (from `join`) | Ask for a new invite. |
| `the new recipients do not include a key you hold` | The change would lock you out. Include a key you can use. |
| `a store needs at least one recipient` | You cannot remove everyone. |
| `this store uses an older, incompatible xpass format` | Created by a development version. Create a new store with `xpass init`. |
| `unsupported store format; was it created by a newer xpass?` | Upgrade xpass. |
| `no store found at DIR` (from `join`) | The folder has no `.xpass_key.enc`. Check the path, or wait for the sync to finish. |
| `your public key ... is not in the recipient list` (from `join`) | You left your own key out of the list. Add it (and ask a member to run `xpass recipients add` for it if the store was made without it). |
| `cannot open the store at DIR with this key` (from `join`) | The store is not encrypted to your key yet. Ask a member to run `xpass recipients add` with your public key, wait for the sync, and try again. |
| `invalid recipient ...: expected a post-quantum age public key (age1pq1...)` | Give a whole `age1pq1...` key; it is about 2000 characters, so check it was not cut off. |
| `recipient age1... is an X25519 age key, which xpass no longer accepts for new recipients` | Make a post-quantum key with `xpass keygen` (or `age-keygen`) and use its `age1pq1...` public key. |
| `warning: profile "X" uses X25519 keys, which are no longer considered safe` | The store predates post-quantum keys. Run `xpass pq status` and [move it](#moving-to-post-quantum-keys). |
| `profile "X" still uses X25519 keys, and age cannot mix them with post-quantum ones` (from `recipients add`) | Move the store with `xpass pq switch` first. |
| `cannot mix post-quantum (age1pq1...) and X25519 (age1...) recipients` | Every recipient of a store must be the same kind. See [Moving to post-quantum keys](#moving-to-post-quantum-keys). |
| `... and the store now uses post-quantum keys: it was probably moved with xpass pq switch on another computer` | Run `xpass pq adopt` with the new recipient list, and compare the store key ID. |
| `this computer's post-quantum key is not among the store's recipients` (from `pq adopt`) | Ask someone who can open the store to run `xpass recipients add` with the key it printed, then run `adopt` again with it in the list. |
| `the store key ID is X, not Y` (from `pq adopt --key-id`) | Not the store that was switched, or it was replaced. Nothing was changed; find out why before going on. |
| `... has version 2, newer than this xpass understands` | An older xpass meets a config with post-quantum profiles. Upgrade xpass. |

### gpg, clipboard, editor

| Message | Meaning and fix |
|---|---|
| `"gpg" not found: install GnuPG or set gpg_program` | Install GnuPG, or set `gpg_program` on the profile. |
| `gpg encrypt failed ...` | The message carries gpg's own explanation, usually an unknown recipient or a missing key. |
| `no clipboard tool found: install wl-clipboard ... or xclip/xsel` | Linux needs one of those for `-c`. |
| `editor ... failed` | Your editor exited with an error; nothing was saved. |

### Unlocking and the passphrase window

| Message | Meaning and fix |
|---|---|
| `unlocking a terminal is not supported on this platform` | Windows and the BSDs; xpass keeps asking. |
| `profile "X" uses gpg, which has its own agent` | Use `gpg-agent`'s cache. |
| `the key file ... is not protected by a passphrase, so there is nothing to unlock` | Plain `age-keygen` key; there is no passphrase to cache. |
| Asked for the passphrase although unlocked | Only commands started **directly** by the unlocked shell are served: not scripts, `make`, `xargs` or other terminals. See [agent.md](agent.md). |
| `prompt = "pinentry" is set but no pinentry program was found` | Install one or set `pinentry_program` ([pinentry.md](pinentry.md)). |
| `passphrase entry cancelled` / `timed out` | You closed the window or it timed out. xpass does not fall back to the terminal after this. |

---

## 13. Platform support

| | macOS | Linux | Windows |
|---|---|---|---|
| Store, `age` and `gpg` backends, all commands | Tested | Built and unit-tested; day-to-day use less exercised | Builds; not run |
| `xpass unlock` / `shell` | Tested | Implemented; **not yet run on Linux** | Not supported |
| Clipboard | `pbcopy`, tested | `wl-clipboard`, `xclip`, `xsel`; not run | PowerShell; not run |
| Passphrase window (pinentry) | `pinentry-mac`, tested | Same code; not run | Gpg4win's `pinentry-basic`; not run |
| File permission checks | Yes | Yes | Skipped |

Where something is "not run", the code is shared with macOS and covered by tests that do not need that platform, but nobody has tried it there yet.

---

## 14. Reference

### Command summary

| Command | Does |
|---|---|
| `init [recipients...] [-b age\|gpg] [-d DIR] [--name NAME]` | Create a profile and its store |
| `add PATH [-u] [--url] [-m] [-f]` | Add an entry you type |
| `generate PATH [-l N] [--no-symbols] [-u] [--url] [-c] [-f]` | Add a random password |
| `show PATH [--field NAME] [-c] [--clear-after N]` | Print or copy an entry or field |
| `pw PATH [-c] [--clear-after N]` | Print or copy just the password |
| `run [-f FILE]... [-F] [-e NAME=path]... [--clean-env] -- CMD...` | Run a command with entries as environment variables |
| `ls` | List entries as a tree |
| `find TERM... [--tree]` | Find entries by name |
| `edit PATH` | Edit in your editor |
| `set PATH FIELD [VALUE] [--delete]` | Change one field |
| `set PATH --notes [--delete]` | Replace (from stdin) or remove the notes |
| `rm PATH [-f]` | Delete an entry |
| `cp SRC DST [-f]` / `mv SRC DST [-f]` | Copy or move an entry or prefix |
| `recipients [add [--name NAME]\|remove ...]` | List or change recipients |
| `team`, `team invite NAME [--expires D]`, `team invites [--cancel NAME]`, `team approve [-f]`, `team remove NAME\|KEY... [-f]`, `team accept` | Members of a shared store, invite codes |
| `keygen` | Create a key for a profile, no store |
| `passwd` | Change the passphrase of the profile's key |
| `join -d DIR [--no-wait]` | Join an existing store with an invite code |
| `join RECIPIENT... -d DIR [-b age\|gpg]` | Create a profile for an existing store, listing its recipients |
| `rekey` | Rotate the store key |
| `pq status`, `pq keygen`, `pq switch [RECIPIENT...] [-f]`, `pq adopt RECIPIENT... [--key-id ID]` | Move an X25519 store to post-quantum keys |
| `prune` | Delete unreadable leftover objects |
| `trust-current PATH... \| --all` | Accept rolled-back entries on purpose |
| `unlock`, `shell`, `lock`, `status` | Per-terminal unlock |
| `info [--check]` | Show the active profile and where its files are |
| `version`, `completion`, `help` | Housekeeping |

Global flags: `-p, --profile NAME`, `-h, --help`, `-v, --version`.

### Exit status

`0` success. `1` any error, including `find` with no match and a declined confirmation. `xpass shell` becomes the shell it starts, so the exit status is the shell's own (for example 137 if the shell is killed with `SIGKILL`).

### Limits

| | |
|---|---|
| Entry name | 128 bytes, valid UTF-8 |
| Generated password | 1 to 1024 characters |
| New passphrase | at least 12 characters |
| Entry size | read back up to 16 MiB |

### Files xpass creates

| Where | What |
|---|---|
| Config directory | `config.toml`, `.config.lock`, `keys/<profile>.txt`, `state/<profile>.json` (+ `.lock`); `state/<profile>.invites.json` while invites made here are open, `state/<profile>.join.json` while a join by code waits; during and after a move to post-quantum keys also `keys/<profile>.pq-pending.txt` (until finished) and `keys/<profile>.x25519-retired.txt` |
| Store folder | `.xpass_key.enc`, `objects/` (one file per entry), `.xpass.lock`, `.xpass.write.lock`; `.xpass-invites/` while invites are open |
| Temporary | `xpass-edit-*` directory during `edit` (wiped), agent sockets while a terminal is unlocked |

Agent sockets are in `$XDG_RUNTIME_DIR/xpass`, else the user cache directory's `xpass/agent`, else `$TMPDIR/xpass-<uid>`; always in a directory only you can enter.

### Environment variables xpass reads

| Variable | Used for |
|---|---|
| `VISUAL`, `EDITOR` | `edit` |
| `SHELL` | `xpass shell` (falls back to `/bin/sh`) |
| `XDG_CONFIG_HOME`, `XDG_DATA_HOME`, `XDG_RUNTIME_DIR`, `TMPDIR`, `HOME`, `APPDATA`, `LocalAppData` | Locations |
| `GNUPGHOME` | Finding `gpg-agent.conf` for the pinentry, and gpg itself |
| `LC_CTYPE` | Passed to pinentry |
| `DISPLAY`, `WAYLAND_DISPLAY`, `SSH_CONNECTION`, `SSH_TTY` | `prompt = "auto"` decides whether a window is possible |

xpass sets `XPASS_SHELL=<profile>` inside `xpass shell`. There is deliberately **no** variable or flag to change how the passphrase is asked for: whatever program runs xpass could set it.
