# xpass store format (version 1, key file version 2) and threat model

## Layout

```
<data_dir>/
  .xpass_key.enc      the store key and member list, encrypted by the backend
  objects/
    <filename>        one file per entry
  .xpass-invites/     open invites and the answers to them (see "Invites")
```

Local, per-machine state is kept outside the data directory:

- `<config dir>/xpass/config.toml`: profiles, including `key_id` and `roster_gen` (see below).
- `<config dir>/xpass/state/<profile>.invites.json` and `<profile>.join.json`: open invites made here, and a join by invite code that is waiting (see "Invites").
- `<config dir>/xpass/keys/<profile>.txt`: the age identity, protected by a passphrase (age backend).
- `<config dir>/xpass/keys/<profile>.pq-pending.txt` and `<profile>.x25519-retired.txt`: only during and after a move to post-quantum keys (see below).

## Backend recipients

With the age backend, the store key file and every entry are age files encrypted to the profile's recipients. New stores and new recipients must be **post-quantum** age keys: hybrid ML-KEM-768 + X25519 (`age1pq1...` recipients, `AGE-SECRET-KEY-PQ-1...` identities, recipient stanza type `mlkem768x25519`). Stores made before them use X25519 keys (`age1...`, stanza type `X25519`); they keep working, with a warning, until they are moved. age refuses to encrypt one file to both kinds, so every file in a store is one kind or the other.

Moving a store does not change anything described below: the key payload, filenames and entry envelope are the same, so the format version stays 1. Whether a store is post-quantum is read from the recipient stanzas in the header of `.xpass_key.enc`, without decrypting it.

## Keys

The store key is 32 random bytes (`master`). `.xpass_key.enc` is the backend encryption of

```
0x02 || master || body          body = JSON {"gen": N, "members": [...], "prev": [...]}
```

described under "Member list" below. Version 1 key files (`0x01 || master`, written by xpass releases from before member lists) are still read; they have no member list.

Four values are derived with HKDF-SHA256 (expand only, since `master` is uniformly random), each with its own `info` string, so no key is used for two purposes:

| Derived value | info | Use |
|---|---|---|
| `nameKey` | `xpass v1 filename aead` | AES-256-GCM key for filenames |
| `nonceKey` | `xpass v1 filename nonce` | HMAC-SHA256 key for the filename nonce |
| `macKey` | `xpass v1 entry mac` | HMAC-SHA256 key authenticating entries |
| `key_id` (16 bytes, hex) | `xpass v1 key id` | public fingerprint of the store key |

## Member list

The body of a version 2 key file holds:

| Field | Meaning |
|---|---|
| `members` | One object per recipient: `recipient` (the public key or gpg ID), optional `name`, `added` (RFC 3339, informational). Entries and the key file are encrypted to exactly these recipients. |
| `gen` | Counts changes of members and store keys: 1 when the store is created, plus 1 on every `Reencrypt`. |
| `prev` | The `master` values of up to 8 earlier store keys, newest first. A rotation puts the key it replaces at the front. |

Because the body is inside the encrypted payload, only someone holding the store key can write it, and a rotation can only list an earlier key that its author held.

Each computer keeps a copy of the member list as the profile's `recipients` in `config.toml`, the newest `gen` it has seen as `roster_gen`, and the store key's ID as `key_id`. Every time the key file is decrypted, it is compared with them:

| Key file | Action |
|---|---|
| Same `key_id` | Accepted. If `gen` is higher, `recipients` and `roster_gen` are updated and the change is reported (`Team change ...`). |
| Different `key_id`, and `key_id` (or `next_key_id`) is the ID of one of its `prev` keys | A rotation by someone who held the recorded key. Accepted the same way; if the new list has a recipient not in this computer's `recipients`, the user is asked first. |
| `gen` lower than `roster_gen` | Refused: an older key file was put back. |
| Anything else | Refused, as before member lists: the key file was replaced. |

A version 1 key file is checked by `key_id` only; its recipients are the profile's `recipients`. The first `Reencrypt` (after the user confirms) writes version 2. A version 1 key file read where `roster_gen` is already set is refused as a rollback, since it has `gen` 0.

## Invites

`xpass team invite` lets a new member join without public keys being copied by hand. A **code** is 7 words from the BIP-39 English list (2048 words, so 11 bits each): 70 random bits and a 7-bit check (the top bits of `SHA-256("xpass invite check\0" || secret)`) that catches typos. Words are matched on their first 4 letters, which are unique in the list.

```
K        = scrypt(secret, salt = "xpass invite v1", N = 2^17, r = 8, p = 1, 32 bytes)
id       = HKDF-Expand(K, "xpass invite v1 id", 16)          hex, names the files
reqKey   = HKDF-Expand(K, "xpass invite v1 request", 32)     AES-256-GCM
storeKey = HKDF-Expand(K, "xpass invite v1 store", 32)       HMAC-SHA256
```

Files in `.xpass-invites/`:

- `<id>.invite`, written by the inviting member: `{"v": 1, "expires": T, "tag": HMAC(storeKey, "xpass invite tag v1\0" || key_id || "\0" || T)}`. It names nobody and holds no key.
- `<id>.<random>.request`, written by the joiner: `nonce || AES-GCM(reqKey, nonce, {"recipient": R}, aad = "xpass invite request v1\0" || id)`. Each answer gets its own file.

The inviting computer keeps `K`, the name and the expiry in `state/<profile>.invites.json`. `team approve` decrypts the requests: none means "not answered yet"; two or more distinct recipients mean the code leaked, and the invite is withdrawn with nobody added; one is shown and, once confirmed, added with `Reencrypt` (named in the member list). The invite's files are then deleted.

The joiner keeps `K` and the invite in `state/<profile>.join.json` while waiting. Once its key decrypts the key file, it checks the tag against the store's `key_id` and its `prev` IDs (a rotation in between is fine), and refuses the store if none matches: a store that the person who made the invite never saw cannot be joined with it.

What this gives:

- Someone who can read the folder learns from it neither the joiner's public key nor anything to check a guess of the code against, except by running scrypt on the guess; there are 2^70 codes.
- A request can only be made by someone holding the code. The joiner only accepts a store the code's creator knew the key of.
- Someone who has the code **and** can write to the folder can answer it. If the real joiner answers too, `approve` sees two keys and refuses. If they answer first and the inviting member approves before the real joiner answers, they are in: the code must be sent privately, and `approve` shows the key so it can be compared with the one the joiner's `join` printed.

## Filenames

```
nonce    = HMAC-SHA256(nonceKey, path)[:12]
filename = base32(0x01 || nonce || AES-GCM(nameKey, nonce, path, aad = 0x01))   (no padding)
```

Names are deterministic: the same path always gives the same filename, so devices that sync the directory never create two files for one entry. Paths are limited to 128 bytes so the filename stays under 255 bytes.

Valid paths are non-empty UTF-8 with no control characters, no leading, trailing or doubled `/`, and no `.` or `..` segments.

## Entries

The file holds `backend.Encrypt(envelope)`, where the envelope (version 2) is

```
0x02 || counter (uint64, big endian) || mac (32 bytes) || data
mac = HMAC-SHA256(macKey, "xpass-entry-v2\0" || len(path) as uint64 BE || path || counter as uint64 BE || data)
```

The backend encrypts to public recipients, so anyone with write access could produce a file the backend accepts. Only someone holding the store key can produce a valid `mac`. `Get` recomputes it for the requested path, so a forged entry, an entry moved to a different path, or an entry whose counter was changed is rejected.

The counter increases with every write of the entry. See "Rollback protection" below.

Version 1 envelopes (`0x01 || mac || data`, MAC over path and data only, domain string `xpass-entry-v1`) are still read, as counter 0, and are rewritten as version 2 the next time the entry is written.

## Files in the data directory

Besides `.xpass_key.enc` and `objects/`, the directory holds two empty lock files, `.xpass.lock` and `.xpass.write.lock`. They are not synced state and can be ignored by sync tools.

## Locking

Locks are advisory file locks (`flock` on Unix, `LockFileEx` on Windows) and only coordinate processes on one machine.

- `.xpass.lock` is held **shared** by every normal command for its whole run, and **exclusive** by maintenance (`recipients add/remove`, `rekey`), which therefore waits for running commands and keeps new ones out.
- `.xpass.write.lock` is held exclusively for the moment of each write or delete, which makes the compare-and-swap in `SetIf` atomic. A write is conditional on the *version* of the entry (a hash of its file) read earlier; `edit`, `add`, `generate`, `cp` and `mv` use it so that a change made in between is reported instead of overwritten.
- `Init` creates `.xpass_key.enc` only if it does not exist (hard link from a temp file), so two racing `init`s cannot replace each other's key.
- `config.toml` is updated through a locked read-modify-write (`<config dir>/.config.lock`).

## Changing recipients and rotating the store key

`Reencrypt` (used by `recipients add/remove`, `rekey`, `team approve` and `team remove`) runs under the exclusive lock. The CLI applies the requested change (add or remove recipients) to the member list in the key file as loaded, not to the config's copy, so a member added elsewhere is not dropped by a computer that has not seen them yet.

1. Read and verify every entry. Any failure aborts with nothing changed.
2. Encrypt the key file (with `gen` + 1, the new member list and, when rotating, the old `master` at the front of `prev`) for the new recipients and test-decrypt it, so the change cannot lock out the person running it.
3. `BeforeWrite` hook: the CLI saves the new recipient list to the config (only now, so a refused change never touches it).
4. Write every entry for the new recipients. When rotating, the names are new, so these are new files next to the old ones.
5. `BeforeCommit` hook: when rotating, the CLI records `next_key_id` in the config, so either key is accepted from here on.
6. **Commit point:** atomically replace `.xpass_key.enc`. Before it the old state is complete and readable; after it the new one is.
7. When rotating, delete the old objects. After an interruption they remain as unreadable objects; `List` reports them and `prune` removes them.
8. The CLI promotes `next_key_id` to `key_id` and records the new `roster_gen`.

If the process stops before the commit point, the key file still holds the old member list, and the next command brings the config's copy back in line with it; running the change again finishes it.

Adding a recipient keeps the store key (names do not change). Removing one rotates it: a former recipient who kept the old key file could otherwise still derive filenames and compute entry MACs. Rotation does not make data they already copied unreadable.

## Moving to post-quantum keys

`xpass pq` moves an X25519 store to post-quantum recipients. Per profile, on each computer:

| File | Contents |
|---|---|
| `keys/<profile>.txt` | During the move: the old X25519 identity **and** the new post-quantum identity, one per line, under the same passphrase. Afterwards: the post-quantum identity only. |
| `keys/<profile>.pq-pending.txt` | The post-quantum identity alone, under the same passphrase. Exists only until the move is finished on this computer. |
| `keys/<profile>.x25519-retired.txt` | A byte-for-byte copy of the key file from before the move, kept to open old copies of the store. |

`pq keygen` writes them in this order: the retired copy (create-only; an existing one is accepted only if identical), the pending file, then an atomic replacement of the key file with both identities. The new public key is shown only after that last step, so an interrupted run leaves no key in use that is not in the key file, and a rerun continues. A key file that already holds a post-quantum identity is left alone.

`pq switch` then runs `Reencrypt` (previous section) with the new recipients and **always rotates the store key**: the old store key is in every harvested copy of the X25519-encrypted `.xpass_key.enc`, so keeping it would let whoever breaks X25519 derive the new filenames and forge entry MACs. Because the key file holds both identities, it can read the store before and after the commit point, so the switch needs no separate commit on the key side. Finally the pending file is renamed over the key file. Crash behaviour:

- Before the commit point: the old store is intact; the config may already list the new recipients (`BeforeWrite`). `pq status` reports an interrupted switch and `pq switch` reruns it.
- After the commit point, before the rename: the store is post-quantum and the key file still opens it. Rerunning `pq switch` (or `adopt`) only does the rename.

Other computers have not changed `key_id`, so their next command fails the store key check (with a pointer to `pq adopt`, chosen when the store header is post-quantum and the profile's recipients are not); they cannot write X25519 entries into the switched store. `pq adopt RECIPIENT...` checks that the header is post-quantum, opens the store with this computer's identities, shows the new `key_id` and has the user confirm it against the one `switch` printed (or compares it with `--key-id`), then sets `recipients` and `key_id` in one config update and does the rename. The rollback records start afresh, as after any rotation.

Unlocked terminals hold only the old identity, so the `pq` commands lock this profile's agents first.

Once any age profile has `age1pq1` recipients, `config.toml` is written with `version = 2`. xpass releases from before post-quantum keys cannot parse those recipients, and refuse a newer config version with a clear message instead.

## Rollback protection

Each write of an entry carries a counter, one more than the highest of (a) the counter in the file being replaced and (b) the highest this machine has seen for that entry. Reading the current file first is what keeps two devices from issuing numbers below each other's.

Each machine keeps, **outside the synced store**, `<config dir>/xpass/state/<profile>.json`: for every entry, keyed by its encrypted filename, the highest counter seen and whether the entry was seen deleted. The file is tied to the store key's ID and starts afresh if the key changes. Every read compares the counter in the file with this record:

- lower than the record: refused as a **rollback** (an older authentic copy was put back);
- equal to the record of a **deleted** entry: refused (a deleted entry reappeared);
- higher: accepted, and the record is raised.

`xpass ls` and `find` also report entries recorded here that are no longer in the store (deleted on another device, or removed by someone with write access) once, and record them as deleted so a copy that comes back is refused. `xpass trust-current` accepts the version in the store now, for example after restoring a backup on purpose.

Rotating the store key (`recipients remove`, `rekey`) rewrites every entry with counter + 1, moves the records to the new filenames, and carries the deletion records across.

Limits:

- Only what **this machine has seen** is protected. A device that has never read an entry cannot tell that an older version was swapped in, and a brand-new device trusts what it finds first.
- A deletion made on another device is noticed, not prevented, and cannot be told apart from an attacker deleting the file; it is reported once.
- Two devices that create the same path independently while out of sync can make one of them see the other's entry as a rollback or reappearance. `trust-current` resolves it.
- The record is local state. Someone who can edit it (that is, who already runs code as you) can lower it.
- The records are keyed by encrypted filename, so they add no name information beyond what the store folder already shows.

## Entry contents

What the store encrypts is opaque to the store, but xpass gives it a convention (implemented in `internal/entry`) so that fields can be read back reliably. It is a convention on the decrypted text, not part of the cryptographic format, and it works for entries written by earlier versions.

- **Line 1 is the password**, always, even if it looks like a field.
- **Field lines** have the form `key: value`: a key made of a letter followed by letters, digits, `_` or `-`; a colon; then a space or tab (or nothing, for an empty value). Keys are case-insensitive, values are trimmed, and if a key appears twice the first occurrence wins.
- **Everything else is a note.** Lines such as `https://example.com`, `username:bob` (no space) or indented text are notes. Notes are preserved exactly when xpass rewrites an entry.
- The CLI writes `username` and `url`. Values it writes must be a single line with no control characters, because a line break would let a value inject extra fields.
- Line endings are normalised to `\n` and a final newline is ensured when an entry is rewritten.

`xpass show --notes` prints the note lines (everything after line 1 that is not a field, in order). `xpass set PATH --notes` replaces all note lines with new ones appended after the fields, and refuses text in which a line would read as a field, so that what is written is what `--notes` reads back; `--notes --delete` removes them.

`xpass show --field NAME` prints one field; `--field password` is the first line. `xpass set PATH FIELD [VALUE]` sets, replaces or (with `--delete`) removes one field, and `set PATH password` replaces the first line; each touches only that line and writes with a version check like `edit`.

## What is and is not protected

**Most of the limits below are not specific to xpass.** Any password manager that keeps its data in files on a computer you use, and moves them between computers through something you do not fully control, has them. That includes `pass(1)`, the tool xpass is modelled on, and other file-based managers. xpass narrows some of them and cannot remove the rest. The comparison table at the end of this section puts each limit next to what `pass` does, so you can see which are inherent and which xpass improves.

Defended against:

- **Someone reading the disk or a sync provider's copy.** Entry contents and path names are encrypted. Nothing is readable without the age identity (and its passphrase) or the gpg key.
- **Planting or swapping entries.** Detected by the entry MAC.
- **Replacing `.xpass_key.enc`.** A substitute key has a different `key_id`. Each profile records the `key_id` on first use in the local config, which is not synced, and later loads refuse a mismatch. The first load on a new machine trusts what it sees.

Not defended against (each of these applies to `pass` too, as the table shows):

- **Malware running as you.** It can wait for you to enter the passphrase, replace the `xpass` binary, or read your terminal. xpass does not use the OS keyring or biometrics because any same-user process could read what they unlock.
- **A removed recipient's old copies.** Rotating the key stops them reading or forging anything new, not anything they already have.
- **A removed recipient who can still write to the folder.** They know the old store key, so they can write a key file whose `prev` holds it and whose member list includes them; a computer that has not yet seen the real removal treats that as a rotation. It asks before accepting a list that adds someone it has not seen, but a computer that still lists them (because it missed the removal) does not ask. Removing their access to the folder is part of removing a member.
- **Two changes of members at once.** Changes on different computers are not merged; the key file written last wins. Make one change at a time.
- **Earlier store keys.** Members added after a rotation can read the earlier keys in `prev`. With an old copy of the store, those reveal its entry names; the contents stay encrypted to that copy's recipients.
- **Copies made before a move to post-quantum keys.** Copies of an X25519 store taken earlier (sync history, Git, backups) stay X25519-encrypted; someone who later breaks X25519 can read them, including the old store key. The move rotates the store key, so this does not extend to anything written afterwards. Change the passwords that matter.
- **Rollback of what this machine has not seen.** See "Rollback protection" for exactly what is and is not caught.
- **Deletion.** Anyone with write access can delete entries or the whole store. Keep a backup.
- **Metadata.** The number of entries, the size of each entry file (which tracks password length), the length of each path (the filename is `len(path) + 29` bytes before base32 encoding), and modification times are visible. Names and directory structure are not.

### How this compares with pass

`pass` encrypts each password with GPG and keeps the files in a directory (often a Git repository). The table says what each tool does about the same threat. "Stock `pass`" means `pass` on its own; it has an ecosystem of extensions, and some of them change the picture for names (see the notes after the table). Where it says "not detected by pass itself", pass can still be combined with other measures such as signed Git commits; the point is that the tool alone does not do it.

| Threat | `pass(1)` | xpass |
|---|---|---|
| Someone reads your disk, backup or sync folder | Contents are encrypted. In stock pass **file and folder names are not**, so the list of services you use is visible. Extensions can hide them (see below) | Contents **and names** are encrypted, always |
| Number of entries, entry sizes, modification times | Visible | Visible (same) |
| Someone with write access plants or swaps entries | Not detected by pass itself: GPG encrypts to a public key, so anyone can create a valid-looking `.gpg` file, and nothing ties a file to its name. (pass can verify signatures on its recipient list and you can sign Git commits, but entries are not authenticated individually.) | Detected: each entry is authenticated together with its name |
| Someone with write access puts back an old version of an entry | Not detected by pass itself; Git history lets you notice if you look | Detected for entries this computer has already seen, see "Rollback protection" |
| A computer that has never seen an entry, or a new computer | Nothing to detect with | Cannot detect either (the limit stated under "Rollback protection") |
| Someone with write access deletes entries or the store | Possible; Git history or a backup recovers | Possible; noticed once on computers that had seen the entry; a backup recovers |
| Malware running as you | Can use `gpg-agent`'s cached passphrase from any process of yours for as long as it is cached, and can imitate or watch a terminal passphrase prompt | Same class of limit. The per-terminal unlock narrows who can use a cached passphrase to commands started by the unlocked shell (see [agent.md](agent.md)), but code running inside that shell, or a replaced `xpass` binary, still wins |
| A removed recipient who kept an old copy | Re-encrypting for the new recipients does not change what the old key can read in older copies or in Git history | Same for anything copied before removal; removal additionally rotates the store key so they cannot derive new names or forge entries |
| Weak or leaked passphrase / private key | Same | Same |
| Harvest now, decrypt later (a future break of elliptic-curve keys) | Depends on the GPG key: Curve25519 keys are exposed, RSA keys of 3072 bits or more are an interim choice | New stores use post-quantum age keys (ML-KEM-768 + X25519); older X25519 stores move with `xpass pq`. Copies made before the move stay exposed. gpg profiles: as for pass |

**Hiding names in pass.** Stock pass does not encrypt names, and its own documentation says so; the community has worked around it with extensions. Two that are documented in their READMEs:

- [pass-tomb](https://github.com/roddhjav/pass-tomb) keeps the whole password tree inside an encrypted Tomb volume, opened with `pass open` and closed with `pass close`. Names are hidden **while the volume is closed**; while it is open the tree is visible in `~/.password-store`, with an optional auto-close timer. It depends on Tomb and dm-crypt, so it is for Linux (its README says it is not compatible with Mac systems), and the volume has a fixed size chosen when it is created.
- [pass-code](https://github.com/alpernebbi/pass-code) gives every entry a random file name and keeps the mapping from real names to random ones in an encrypted file (`.passcode.gpg`). On disk the store is a flat list of random names, always; the real names appear through `pass code ...` commands, which need your GPG key. The number of entries remains visible.

So the threat "names visible on disk" is **not unique to xpass and not unsolvable in pass**. What differs is the design. Those extensions keep using pass's files, Git workflow and tooling, which is a real advantage if you already depend on them. xpass instead derives each file name from the entry's path with a key, so there is no volume to open and close and no single index that every new entry must change, and the same authentication that hides the names also ties each entry to its name. The READMEs of the extensions above do not discuss syncing several computers, and this document makes no claim about how they behave there. There are further pass extensions in the same spirit; see the extension list on the pass website.

The security of both tools rests on the same two things: the strength of the key and passphrase, and the computer you type them on being trustworthy. If you need protection from malware running as you, no file-based manager can fully provide it. A separate machine or a hardware key that asks for a physical touch on every use (xpass's gpg backend supports one) is the practical answer.

## Compatibility

The key file payload is version 2 (with the member list); version 1 payloads are still read and are rewritten as version 2 on the first change of members, after the user confirms. xpass releases from before member lists refuse a version 2 key file as "created by a newer xpass". Filenames and the entry envelope did not change.

Format version 1 is not compatible with stores made before it (their key payload is a raw 32 bytes and entries have no MAC). `xpass` reports this and does not attempt to read them. The entry envelope has since moved to version 2 (adding the counter); version 1 envelopes are still read. A change to any construction above must bump the relevant version byte.

## Recipients in the config

With a version 2 key file the member list, not `recipients` in `config.toml`, decides who entries are encrypted to; each time the store key is read, `recipients` is replaced from the member list. If the config's list did not parse (age recipients are bech32, so a changed, missing or extra character fails the checksum), or differs while the member list's `gen` is the one this computer last recorded, the replacement is reported as a warning. For a version 1 key file the config is the only source, so a list that does not parse stops the command before anything is encrypted.

## Recipient fingerprints

`xpass info` and `xpass recipients --fingerprints` show an age recipient as `hex(SHA-256("xpass recipient fingerprint v1\n" || recipient)[0:10])` in five groups of four hex digits. It is only for display and comparison by people; nothing reads it back, so it is not part of any stored format.
