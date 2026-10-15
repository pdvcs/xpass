# Asking for the passphrase in a separate window (pinentry)

By default xpass asks for the passphrase in the terminal. It can ask through a **pinentry** program instead, the same helper `gpg` uses: a separate window, so what you type does not pass through the terminal.

## Turning it on

In `config.toml` (next to your profiles):

```toml
prompt = "pinentry"        # or "auto"; the default is "terminal"
pinentry_program = "/opt/homebrew/bin/pinentry-mac"   # optional
```

| `prompt` | Behaviour |
|---|---|
| `terminal` (default) | Ask in the terminal, as always. |
| `auto` | Use a graphical pinentry if one is found and this looks like a desktop session; otherwise ask in the terminal. If you name a `pinentry_program` that does not exist, that is an error, not a silent fallback. |
| `pinentry` | Always use a pinentry. If none is installed or it cannot show a window (for example over SSH), the command fails instead of asking in the terminal. |

Use `pinentry` when you want the protection. `auto` is for convenience: on Linux the "is there a desktop" test looks at `DISPLAY`/`WAYLAND_DISPLAY` and `SSH_*` in the environment of the xpass process, and a program that starts xpass can change those to push it into the terminal fallback.

There is deliberately **no environment variable and no command-line flag** to change the mode, for the same reason: both can be set by whatever program runs xpass, and the point is that such a program cannot pick how you are asked.

## Which pinentry is used

1. `pinentry_program` from the config, if set.
2. The program named by `pinentry-program` in `~/.gnupg/gpg-agent.conf` (or `$GNUPGHOME`), if you already set one up for gpg and it is a graphical one.
3. The first graphical pinentry found: `pinentry-mac` (Homebrew locations first, then `PATH`) on macOS; `pinentry-gnome3`, `pinentry-qt`, `pinentry-gtk-2`, ... on Linux; Gpg4win's `pinentry-basic` on Windows. Fixed install locations are tried before `PATH`.

Terminal pinentries (`pinentry-curses`, `pinentry-tty`) are never picked automatically, because they give none of the isolation; you can still name one in `pinentry_program`.

To install: macOS `brew install pinentry-mac`; Debian/Ubuntu `apt install pinentry-gnome3`; Fedora `dnf install pinentry-gnome3`.

## What it is used for

Only passphrase prompts: the passphrase asked on each command, by `unlock` and `shell`, and when `init` creates a key (one dialog with two fields, minimum length enforced). Confirmations (`rm`, overwrite, `recipients`) and the password you type into `add` or `set` stay on the terminal.

## What the dialog says

xpass writes the text, from the command it was started with:

> Unlock xpass profile 'work' to run: xpass show bank

It contains the command and entry paths, never values, passwords or recipients. A script that makes xpass ask cannot change this text, so a prompt for something you did not just run stands out. xpass never asks pinentry to offer saving the passphrase in the keychain.

## What it does and does not protect against

Protects against programs in your terminal that:

- read what you type (the tty, or the keystroke injection on systems that allow it);
- imitate xpass's prompt as terminal text.

Does not protect against:

- a program that opens its own window titled "xpass": a window cannot prove who asked. The defence is noticing a prompt you did not expect;
- malware that replaces the `xpass` binary or the pinentry program, reads xpass's memory, or already runs inside your session with access to your windows;
- a cancelled or timed-out dialog being retried by someone else: xpass itself never falls back to the terminal after a cancel or a timeout.

## Platforms

- **macOS**: `pinentry-mac` was checked against the real program (`XPASS_REAL_PINENTRY=/opt/homebrew/bin/pinentry-mac go test ./internal/pinentry -run Real -v` opens a dialog that closes itself). `pinentry-mac` reports a timeout as a cancel.
- **Linux and Windows**: the protocol code is the same and is tested with a fake pinentry, but no real GNOME/Qt/Windows pinentry was tried. The check above works with any pinentry if you want to verify yours.
- It also works with the age agent: the dialog appears for `xpass unlock`, and later commands in that shell do not ask at all.
