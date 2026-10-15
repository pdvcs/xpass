# Setting up a shared store for a team

This walks a team through creating **one store that every member can read and write**, kept in sync with OneDrive, Dropbox, Syncthing or similar. Every member has their own private key, and nobody ever sends a private key or passphrase to anyone else.

Read [Concepts](user-guide.md#3-concepts) first if *recipient*, *store* and *profile* are new words. The commands used here are described in the [User Guide](user-guide.md); this document puts them in order for a group.

## How it works

- Each member has an **age key pair**. The private half stays on that member's computer, protected by their own passphrase. The public half (`age1...`) is safe to share.
- The store holds one random *store key*, encrypted once for every member's public key (the **recipients**). Anyone on the list can open it, and so can read and write every entry.
- The store is an ordinary folder, so the sync tool just copies it. Keys, config and local state are **not** part of the store and are never synced.

```text
 Alice's computer            sync folder              Bob's computer
 ┌────────────────┐     ┌───────────────────┐     ┌────────────────┐
 │ private key A  │     │ .xpass_key.enc    │     │ private key B  │
 │ config.toml    │     │ objects/...       │     │ config.toml    │
 │ state/         │     │ (encrypted for    │     │ state/         │
 └────────────────┘     │  Alice and Bob)   │     └────────────────┘
        not synced      └───────────────────┘          not synced
                            synced
```

Everyone on the recipient list has the **same power**. There is no administrator: any member can add or remove recipients, and can read and delete every entry. Only include people you trust with all of it. If some secrets should be visible to only some people, use a separate store for them.

## What you need

- xpass installed on every member's computer ([Install](user-guide.md#1-install)).
- A shared folder that all members will sync, named here `TeamPasswords`. Examples: `~/OneDrive/TeamPasswords`, `~/Dropbox/TeamPasswords`, `~/Sync/TeamPasswords`. The location can differ per computer.
- One member to act as the **lead**: the person who creates the store. Nothing about the lead is special afterwards.

---

## Step 1: Every member makes a private key

Do this on **your own computer**, including the lead. The profile will be called `team`:

```bash
xpass -p team keygen
```

xpass asks for a passphrase of your choice (at least 12 characters, entered twice; use a long phrase, since the key file could be copied) and prints:

```text
Your passphrase-protected key for profile "team" is at <config dir>/keys/team.txt
Back up that file together with your passphrase. If either is lost, your passwords cannot be recovered.
Public key (safe to share): age1qyq...
```

The **config directory** is `~/Library/Application Support/xpass` on macOS, `~/.config/xpass` on Linux and `%AppData%\xpass` on Windows. `keygen` makes only the key; it creates no store and no profile.

Keep a copy of `keys/team.txt` and your passphrase somewhere safe, such as an offline backup. If either is lost, you lose access to the team store.

## Step 2: Collect the public keys

Each member sends the lead their **public key** (the `age1...` line). It is not secret, so chat or email is fine. What matters is that it really came from that person: a key swapped in transit would let a stranger read the whole store. Confirm each key with its owner over a second channel, such as reading the last 8 characters aloud on a call.

The lead now has a list, for example:

```text
age1alice...   Alice (the lead)
age1bob...     Bob
age1carol...   Carol
```

Everyone must have their own key on the list, **including the lead**.

## Step 3: The lead creates the store

The lead creates the store inside the shared sync folder, naming every public key:

```bash
xpass -p team init -d ~/OneDrive/TeamPasswords age1alice... age1bob... age1carol...
```

xpass encrypts the store key for all of them. Because you gave public keys it does not generate a key: it uses the one `keygen` made (`Using the key at ...`). It prints a **Store key ID**; the lead sends it to the team now, since members compare it in step 5. Check that it works:

```bash
xpass -p team ls         # asks for the lead's passphrase; an empty store lists nothing
xpass -p team add example/test
```

If `init` complained, nothing was created. Fix what it names and run it again.

## Step 4: Wait for the sync

Before anyone else touches the store, let the sync tool finish. Check on **each** member's computer that the `TeamPasswords` folder contains `.xpass_key.enc` and an `objects` folder, and that the sync tool shows nothing pending. Starting early works against a half-copied store and gives confusing errors.

Settings that help, per tool:

| Tool | Advice |
|---|---|
| OneDrive | Mark the folder **Always keep on this device**, so entries are real files and not cloud placeholders. |
| Dropbox | Keep it off "online-only"; use **Make available offline**. |
| Syncthing | Share the folder as **Send & Receive** on every device. The `.xpass.lock` and `.xpass.write.lock` files are local to each computer and can be listed in `.stignore`. |

Only sync the store folder. **Never sync the xpass config directory**; it holds the private key and per-computer state.

## Step 5: The other members connect

Each other member joins the existing store with the same list of public keys. Use the path where **your** sync tool put the folder:

```bash
xpass -p team join -d ~/Dropbox/TeamPasswords age1alice... age1bob... age1carol...
```

xpass asks for your passphrase, checks that your key is in the list and opens the store, then prints:

```text
Joined the store at /Users/bob/Dropbox/TeamPasswords as profile "team"
Store key ID: 3f9a...
```

**Compare the Store key ID with the one the lead sent.** They must be identical. A mismatch means you connected to a different store than the lead made; do not use it. If `join` says there is no store, the sync has not finished. If it says it cannot open the store, the lead's list did not include your key yet (see "Adding a new member").

Then try it:

```bash
xpass -p team show example/test
```

If this works, you can read what the lead wrote. Add something of your own and ask the lead to read it.

If you have other profiles, set `default_profile = "team"` in `config.toml`, or always pass `-p team`.

---

## Everyday use

- Use it as normal: `add`, `generate`, `show`, `edit`, `find`. Everything is in the [User Guide](user-guide.md#4-everyday-commands).
- Two people editing **different** entries never conflict. Two people editing the **same** entry at the same moment is up to the sync tool; give the entry a quick heads-up in chat.
- If a sync tool creates a "conflicted copy", `xpass ls` warns about an unreadable file. Decide which version to keep, then run `xpass prune` to delete the unreadable one.
- If xpass says an entry is older than the newest it has seen and you expected that (for example a restore), run `xpass trust-current ENTRY`. Otherwise treat it seriously; see [Safety features](user-guide.md#10-safety-features).
- Turn on [`xpass shell`](agent.md) to avoid retyping your passphrase on every command.

## Giving secrets to an application

Applications usually need several secrets. Instead of each developer exporting them in a shell, commit a **mapping file** that lists which entry feeds which environment variable. It contains paths only, no secrets:

```text
# app.env (in the application's repository)
APP_CSRF_SECRET=foo-app-dev/csrf-secret
APP_DB_PASSWORD=foo-app-dev/db
APP_API_KEY=foo-app-dev/api#token
```

Every member who is a recipient of the store then starts the application with:

```bash
xpass -p team run -f app.env -- ./start-app
```

xpass decrypts the entries, starts `./start-app` with them in its environment, and keeps nothing in your shell. Name the file `.xpass.env` and `xpass run -F -- ./start-app` reads it from the current directory; `run` never loads that file unless you ask. Details are in [run](user-guide.md#run).

## Adding a new member

1. The new member runs `xpass -p team keygen` (step 1) and sends the lead (or any member) their public key; confirm it as in step 2.
2. A member runs `xpass -p team recipients add age1newperson...`. This re-encrypts every entry and leaves the names alone.
3. Wait for the sync to finish.
4. The new member runs `xpass -p team join -d <folder> ...` (step 5), listing the **full** set of keys including their own.
5. **Every other member** also runs `xpass -p team recipients add age1newperson...` on their own computer. This updates their local list. Until they do, entries they write cannot be read by the new member.

## Removing a member

1. A member runs `xpass -p team recipients remove age1leaver...`. xpass re-encrypts everything for the remaining people **and replaces the store key**. Every file name changes, so the sync tool will see the whole store replaced; give it time.
2. Each remaining member's next command fails with `the store key in ... does not match the one recorded`. This is expected after a removal. In your `config.toml`, delete the `key_id = ...` line of the profile and delete the leaver's key from `recipients`. The next command records the new key. Only do this when you know a removal happened; the same message is also what a swapped key file would cause.
3. **Change the passwords that matter.** The leaver cannot read anything written from now on, but they can still read any copy of the store they already had, including old versions in the sync history or a backup.

## If someone loses their key or passphrase

Nothing about the store is lost as long as one member can still open it. Have that member remove the old public key and add the member's new one (the two procedures above). With no working key and no passphrase, the person cannot recover their access by any other means.

If **every** private key is lost, the store cannot be opened. Keep at least one offline backup of a key file and its passphrase.

## Troubleshooting

| Message | Cause |
|---|---|
| `the new recipients do not include a key you hold` | You are changing recipients in a way that would lock you out. Include your own key. |
| `the store key in ... does not match the one recorded` | A removal or `rekey` happened (step 2 of "Removing a member"), or the key file was replaced. Ask the team first. |
| `ls` warns about files it cannot read | A sync conflict, or the sync is not finished. Wait, then `xpass prune` if a conflicted copy remains. |
| `join`: `no store found at ...` | The sync has not finished or the path is wrong. |
| `join`: `cannot open the store ... with this key` | The store is not encrypted to your key yet. A member must run `recipients add` with your public key; wait for the sync, then retry. |
| `join`: `your public key ... is not in the recipient list` | Add your own key to the list you pass to `join`. |
| Decryption fails for an entry one person wrote | That person's recipient list is out of date. They should run `recipients add` for the new member. |

More messages are in [Troubleshooting](user-guide.md#12-troubleshooting). The details of the three kinds of safety check xpass performs on a synced folder are in [format.md](format.md).

## What this does not protect against

A team store protects entries from anyone who reaches the sync provider or the disks, and detects tampering by anyone with write access to the folder. It does not protect against a member whose computer is compromised, against a member who copies entries out, or against what a removed member already copied. Everything in the User Guide's [Safety features](user-guide.md#10-safety-features) section applies here.
