# Setting up a shared store for a team

This walks a team through creating **one store that every member can read and write**, kept in sync with OneDrive, Dropbox, Syncthing or similar. Every member has their own private key, and nobody ever sends a private key or passphrase to anyone else.

Read [Concepts](user-guide.md#3-concepts) first if *recipient*, *store* and *profile* are new words. The commands used here are described in the [User Guide](user-guide.md); this document puts them in order for a group. The examples use a profile called `acme`.

## How it works

- Each member has an **age key pair**. The private half stays on that member's computer, protected by their own passphrase. The public half (`age1pq1...`, a post-quantum key) is safe to share.
- The store holds one random *store key*, encrypted once for every member's public key. Anyone on the list can open it, and so can read and write every entry.
- The **member list** lives inside the store's encrypted key file. Only someone who can open the store can change it, and every member's computer follows changes made on another one.
- New members join with a **one-time invite code** of 7 words. The code proves to the inviting member that the answer came from the person they sent it to, and proves to the new member that they joined the right store, so nobody copies or compares long keys by hand.
- The store is an ordinary folder, so the sync tool just copies it. Keys, config and local state are **not** part of the store and are never synced.

```text
 Alice's computer            sync folder              Bob's computer
 ┌────────────────┐     ┌───────────────────┐     ┌────────────────┐
 │ private key A  │     │ .xpass_key.enc    │     │ private key B  │
 │ config.toml    │     │   (+ member list) │     │ config.toml    │
 │ state/         │     │ objects/...       │     │ state/         │
 └────────────────┘     │ (encrypted for    │     └────────────────┘
        not synced      │  Alice and Bob)   │          not synced
                        └───────────────────┘
                            synced
```

Everyone on the member list has the **same power**. There is no administrator: any member can invite, approve and remove members, and can read and delete every entry. Only include people you trust with all of it. If some secrets should be visible to only some people, use a separate store for them.

## What you need

- xpass installed on every member's computer ([Install](user-guide.md#1-install)), the same release or newer everywhere.
- A shared folder that all members will sync, named here `TeamPasswords`. Examples: `~/OneDrive/TeamPasswords`, `~/Dropbox/TeamPasswords`, `~/Sync/TeamPasswords`. The location can differ per computer.
- One member to act as the **lead**: the person who creates the store. Nothing about the lead is special afterwards.
- The `age` backend, which is the default. Invite codes do not work with gpg: a gpg team creates the store with everyone's key IDs and adds members with `xpass recipients add` (see [Creating profiles](user-guide.md#creating-profiles) and [Changing who can decrypt](user-guide.md#9-changing-who-can-decrypt)).

---

## Step 1: The lead creates the store

The lead creates the store inside the shared sync folder:

```bash
xpass -p acme init -d ~/OneDrive/TeamPasswords --name Alice
```

(`--name` is how the lead appears in `xpass -p acme team`.) xpass asks for a passphrase of the lead's choice (at least 12 characters, entered twice; use a long phrase, since the key file could be copied), creates the lead's key and the store, and says where the key is. **Back up that key file together with the passphrase**: if either is lost, the lead loses access (the rest of the team does not).

The **config directory**, where keys live, is `~/Library/Application Support/xpass` on macOS, `~/.config/xpass` on Linux and `%AppData%\xpass` on Windows.

Check that it works:

```bash
xpass -p acme add example/test
xpass -p acme ls
```

## Step 2: Wait for the sync

Before anyone else touches the store, let the sync tool finish. Check on **each** member's computer that the `TeamPasswords` folder contains `.xpass_key.enc` and an `objects` folder, and that the sync tool shows nothing pending. Starting early works against a half-copied store and gives confusing errors.

Settings that help, per tool:

| Tool | Advice |
|---|---|
| OneDrive | Mark the folder **Always keep on this device**, so entries are real files and not cloud placeholders. |
| Dropbox | Keep it off "online-only"; use **Make available offline**. |
| Syncthing | Share the folder as **Send & Receive** on every device. The `.xpass.lock` and `.xpass.write.lock` files are local to each computer and can be listed in `.stignore`. |

Only sync the store folder. **Never sync the xpass config directory**; it holds the private key and per-computer state.

## Step 3: Invite each member

For each other member, the lead runs:

```bash
xpass -p acme team invite Bob
```

It prints a code of 7 words, for example `orbit-lemon-acid-tower-fringe-valve-hobby`, usable once within 24 hours (`--expires` changes that). Send it to Bob **privately**: a direct message or a call, not a shared channel. Anyone who has both the code and access to the folder could answer it; if that happens, step 5 notices.

`xpass -p acme team invites` lists the open invites; `--cancel Bob` withdraws one.

## Step 4: The other members join

Each invited member runs, with the path where **their** sync tool put the folder:

```bash
xpass -p acme join -d ~/Dropbox/TeamPasswords
```

and types the code when asked. Separators can be spaces, `-`, `.` or `,`, case does not matter, and the first 4 letters of each word are enough; a mistyped word is caught. If they have no `acme` key yet, `join` creates one and asks them to choose a passphrase (back it up as in step 1). Then it asks to join and waits:

```text
Asked to join. Your public key is 7c01-52de-98ab-3f64-e0b1  age1pq1qq8x7k...3hd0aq; the member who invited you sees the same when approving.
Waiting to be approved and for the folder to sync. You can stop with Ctrl-C and run the same command later to continue.
```

## Step 5: The lead approves

Once the folder has synced, the lead runs:

```bash
xpass -p acme team approve
```

It asks `Add Bob (7c01-52de-98ab-3f64-e0b1  age1pq1qq8x7k...3hd0aq) to profile "acme"?` for each member who answered. The fingerprint is the same on both sides, so if you want to be sure the answer really came from Bob, ask him to read his out (it is in the `join` output, and `xpass recipients --fingerprints` shows it too) before you confirm. After it re-encrypts the store and the folder syncs again, each member's waiting `join` finishes:

```text
Joined the store at /Users/bob/Dropbox/TeamPasswords as profile "acme".
Members: Alice (a41e-07c9-5b2d-90f8-6d33  age1pq1x9w2m4...k7f3pq), Bob (7c01-52de-98ab-3f64-e0b1  age1pq1qq8x7k...3hd0aq) (you)
```

`join` checks that the store is the one the invite was made for, so there is no key ID to compare. If a code was answered from two different keys, `approve` adds nobody for it and says the code leaked; make a new invite and send it more privately.

Then try it:

```bash
xpass -p acme show example/test
```

If you have other profiles, set `default_profile = "acme"` in `config.toml`, or always pass `-p acme`.

---

## Everyday use

- Use it as normal: `add`, `generate`, `show`, `edit`, `find`. Everything is in the [User Guide](user-guide.md#4-everyday-commands).
- `xpass -p acme team` lists the members.
- When someone is added or removed on another computer, your next command says so (`Team change in profile "acme": + Carol (...)`) and carries on. There is nothing to run.
- Two people editing **different** entries never conflict. Two people editing the **same** entry at the same moment is up to the sync tool; give the entry a quick heads-up in chat.
- Make **one change of members at a time**, and let it sync before the next. Two changes made at the same moment on different computers race, and only one of them survives.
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

Every member of the store then starts the application with:

```bash
xpass -p acme run -f app.env -- ./start-app
```

xpass decrypts the entries, starts `./start-app` with them in its environment, and keeps nothing in your shell. Name the file `.xpass.env` and `xpass run -F -- ./start-app` reads it from the current directory; `run` never loads that file unless you ask. Details are in [run](user-guide.md#run).

## Adding a new member

Any member can do it: steps 3 to 5 above. The other members' computers pick up the new member by themselves.

## Removing a member

1. A member runs `xpass -p acme team remove Bob` (the name as `xpass -p acme team` shows it, or the public key). xpass re-encrypts everything for the remaining people **and replaces the store key**. Every file name changes, so the sync tool will see the whole store replaced; give it time.
2. **Take away the leaver's access to the shared folder.** The other members' computers accept the new store key because its key file carries the old one, which shows it was made by a member. The leaver also knows the old key, so while they can still write to the folder they could try the same trick to put themselves back. If a member's computer asks to accept a change adding someone it has not seen, check with the team before saying yes.
3. **Change the passwords that matter.** The leaver cannot read anything written from now on, but they can still read any copy of the store they already had, including old versions in the sync history or a backup.

## Stores made with an older xpass

A store created before xpass kept a member list works as before, and the first change of members (`team approve`, `recipients add` or `remove`, `rekey`) asks once and then upgrades it. **Update xpass on every member's computer first**: releases from before member lists cannot open an upgraded store.

## Moving a team store to post-quantum keys

A team store made before xpass used post-quantum keys is encrypted to X25519 keys (`age1...` without `pq1`), and every command warns about it. age cannot encrypt to both kinds at once, so the whole team moves together. Everyone upgrades xpass first.

1. **Every member** runs `xpass -p acme pq keygen`. It adds a post-quantum key to their key file, protected by the same passphrase, and prints its `age1pq1...` public key. The store keeps working as before. Members send the lead their new public key, and the lead confirms each one over a second channel, such as reading the last 8 characters aloud on a call.
2. **The lead** runs `xpass -p acme pq switch` with every member's new key, their own included:

   ```bash
   xpass -p acme pq switch age1pq1alice... age1pq1bob... age1pq1carol...
   ```

   This rotates the store key and re-encrypts everything; the sync tool sees the whole store replaced. A member left out of the list loses access (you are warned first). The lead shares the `Store key ID` it prints.
3. **Every other member**, once the sync has finished, runs `xpass -p acme pq adopt` with the same list and checks the store key ID it shows against the lead's (or passes it with `--key-id`). Until then their commands stop with a message pointing to `pq adopt`.

A member who was not in the list runs `xpass -p acme pq adopt` with the list anyway; it prints their new key. A member who has switched adds it with `recipients add`, and the member runs `adopt` again with their key added.

Old copies of the store (sync history, backups, a former member's copy) stay encrypted to the old X25519 keys. Change the passwords that matter most. Each member keeps their old key as `keys/acme.x25519-retired.txt` for old backups, and deletes it once those are no longer needed. The details are in the user guide's [Moving to post-quantum keys](user-guide.md#moving-to-post-quantum-keys).

## If someone loses their key or passphrase

Nothing about the store is lost as long as one member can still open it. That member removes the old key (`xpass -p acme team remove Bob`) and invites the person again; their `join` makes a new key. With no working key and no passphrase, the person cannot recover their access by any other means.

If **every** private key is lost, the store cannot be opened. Keep at least one offline backup of a key file and its passphrase.

## Troubleshooting

| Message | Cause |
|---|---|
| `join`: `no store found at ...` | The sync has not finished or the path is wrong. |
| `join`: `there is no invite for this code` | A typo the check did not catch, the folder has not synced yet, or the invite was used, withdrawn or has expired. |
| `join`: `the invite code does not check out` | A word is mistyped or out of order. |
| `join` keeps waiting | The lead has not run `team approve` yet, or the folder has not synced back. Ctrl-C and run the same command later. |
| `join`: `the store at ... is not the one the invite was made for` | Do not use that folder; tell the lead. |
| `team approve`: `... has not answered yet` | The member has not run `join`, or their request has not synced yet. |
| `team approve`: `the code for X was used from more than one key, so it has leaked` | Someone else saw the code and the folder. Make a new invite and send it more privately. |
| `Team change in profile "acme": ...` | Another member added or removed someone. Nothing to do. |
| `the store key of profile "acme" was replaced and the new member list adds ...` | A rotation added someone this computer has not seen. Run `xpass -p acme team accept` in a terminal and check with the team. |
| `the member list in ... is older than one this computer has already seen` | An old copy of the key file was put back. Ask the team. |
| `the store key in ... does not match the one recorded` | The key file was replaced by something that does not show it came from a member. Ask the team; treat it as tampering unless someone re-created the store. |
| `the new recipients do not include a key you hold` | You are changing members in a way that would lock you out. Include your own key. |
| `ls` warns about files it cannot read | A sync conflict, or the sync is not finished. Wait, then `xpass prune` if a conflicted copy remains. |
| `warning: profile "acme" uses X25519 keys` | The store predates post-quantum keys; see "Moving a team store to post-quantum keys" above. |
| `... the store now uses post-quantum keys` | The lead ran `pq switch`. Run `xpass -p acme pq adopt` with the new list. |

More messages are in [Troubleshooting](user-guide.md#12-troubleshooting). The details of the safety checks xpass performs on a synced folder are in [format.md](format.md).

## What this does not protect against

A team store protects entries from anyone who reaches the sync provider or the disks, and detects tampering by anyone with write access to the folder. It does not protect against a member whose computer is compromised, against a member who copies entries out, or against what a removed member already copied. A removed member who can still write to the folder can offer a forged change of members; xpass asks before accepting one that adds someone, but removing their folder access is what closes it. Everything in the User Guide's [Safety features](user-guide.md#10-safety-features) section applies here.
