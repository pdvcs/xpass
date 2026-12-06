# Unlocking a terminal (the agent)

By default xpass asks for the passphrase on every command. `xpass unlock` and `xpass shell` cache it for one terminal, for a limited time.

## Why this exists

A main motivation for xpass is the malware that arrives through package managers (npm, PyPI and the like), which hits developers disproportionately. An install script or a hijacked dependency runs as **you**, with your permissions, and typically goes looking for credentials: password stores, key files, tokens. Fully guarding against code running as you is not possible, but the exposure can be made smaller.

`xpass shell` in a fresh terminal window is the practical measure. The unlocked key is served only to commands started directly by that one shell, so the malware an `npm install` or `pip install` runs in your everyday terminals, editors and build tools finds nothing to ask, and is back to needing your passphrase. The next section describes how that works, and the last one lists what it does not stop. It is a reduction in exposure, not a guarantee.

## Using it

```
xpass unlock [--for 10m] [--max 1h]   unlock this shell
xpass shell  [--for 10m] [--max 1h]   start a new shell that is unlocked until you exit it
xpass status                          is this shell unlocked, and until when
xpass lock [--all]                    lock this shell (or every terminal of yours)
```

Recommended habit: open a **fresh terminal**, run `xpass shell`, do your password work, then exit or close it. In that terminal do not `cd` into untrusted projects (direnv can run code), do not source scripts, and do not install packages.

The agent locks when: `--for` passes without a successful use; `--max` passes (use does not extend it); you run `xpass lock`; or the shell exits.

## How it works

`unlock` asks for the passphrase, decrypts the age identity, and starts a small background process (the agent) that holds it. The identity never leaves the agent: callers send ciphertext and get plaintext back. The identity reaches the agent over a pipe (never the command line); the passphrase never leaves the command that asked for it.

`shell` resolves `$SHELL` before asking for the passphrase, decrypts the identity and starts the agent the same way, then **replaces itself with the shell** (`exec`): the shell keeps the same PID, and the operating system discards the old process memory with every copy of the passphrase and identity in it. While the shell runs, the agent is the only process holding the key.

The agent listens on a unix socket in a private (`0700`) per-user directory, named after the profile and the PID of the unlocked shell (`$XDG_RUNTIME_DIR/xpass`, else the user cache directory, else `$TMPDIR/xpass-UID` when those paths are too long for a socket). A command looks for the socket named after **its own parent PID**, so only commands started by that shell find it.

For every request to decrypt, the agent asks the kernel who is on the other end (`SO_PEERCRED` on Linux, `LOCAL_PEERPID` on macOS) and refuses unless

1. the caller runs as the same user, and
2. the caller's **parent process is the unlocked shell**.

Asking for the status or locking only needs the same user, because neither reveals anything.

A refused caller, a missing agent, an expired agent: all make xpass fall back to asking for the passphrase, exactly as before.

The agent also disables core dumps and refuses debugger attach where the OS allows it (`PR_SET_DUMPABLE` on Linux, `PT_DENY_ATTACH` on macOS).

## What this does and does not protect against

The aim is a **narrower** exposure than the usual alternative, not protection from malware that runs as you. For comparison, `pass` with `gpg-agent` lets any process of your user decrypt for the whole cache lifetime (10 minutes idle, 2 hours at most, by default), from any terminal.

Stopped:

- a script started by something else, even in the unlocked terminal: an npm or pip install script, `make`, `find -exec`, `xargs`, a cron job, a git hook, an IDE task are all descendants of the shell, not children of it;
- processes in other terminals, windows or sessions;
- anything after the timeout, `xpass lock`, or the shell closing.

Not stopped:

- code running **inside** the unlocked shell process: sourced files, `eval`, direnv `.envrc`, prompt or plugin hooks. The programs they start are direct children of the shell. This is why a dedicated terminal is recommended;
- keystroke injection into the terminal, on systems that allow it;
- a same-user attacker who can read the agent's memory despite the hardening (for example as root, or on a system that allows debugging it);
- a fake passphrase prompt: terminal prompts, here as in `pass` with a terminal pinentry, can be imitated by programs in the same session. This applies with or without the agent. Asking through a graphical pinentry (`prompt = "pinentry"`, see pinentry.md) removes the terminal as the place where this can happen;
- an attacker replacing the `xpass` binary or your `PATH`;
- anything on a machine where the attacker is root.

## Which commands count as "started by the shell"

Checked on macOS with zsh, bash 3.2 and bash 5.3:

| Works without asking (direct child of the shell) | Asks for the passphrase (not a direct child) |
|---|---|
| plain commands, aliases, shell functions | scripts, `make`, `xargs`, `find -exec`, `watch` |
| pipelines (`xpass show x \| pbcopy`) | cron jobs, git hooks, IDE tasks |
| `$(xpass show x)` in interactive shells | programs in other terminals |
| `env xpass ...`, `command xpass ...`, `( xpass ... )` | `bash -c '...$(xpass ...)...'` on macOS's bash 3.2 |

Other shells (fish, nushell, ...) were not checked.

## Platforms

- **macOS**: implemented and tested, including a full run with the real binary in an interactive zsh.
- **Linux**: implemented (peer credentials from `SO_PEERCRED`, parent PID from `/proc`), and compiled and vetted for Linux, but **not run** on Linux yet. Please test it there before relying on it.
- **Windows and the BSDs**: not supported. There is no controlling terminal to scope to on Windows, and it would need named pipes and a different way to find the caller's parent. xpass keeps asking for the passphrase there, and `unlock` says so.
- **gpg profiles** are not handled by this agent: gpg has its own (`gpg-agent`, see `default-cache-ttl` in `gpg-agent.conf`).

## Process-ID reuse

The agent watches the shell's PID once a second and exits when it disappears. A process ID could in principle be reused within that second; the agent also refuses everything after its idle and maximum times, which bounds the window.
