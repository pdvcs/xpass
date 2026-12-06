#!/usr/bin/env bash
# Back up an xpass profile into the current directory: one .tgz each for the
# key files, the store and the config, so they can be kept in different places.
#
#   scripts/backup.sh [xpass options]      e.g.  scripts/backup.sh -p work
#
# Everything after the script name is passed to xpass (use -p to pick a
# profile). Set XPASS to use a binary that is not on your PATH.
#
# The list of files comes from `xpass info --backup --paths=...`, which refuses
# (and so does this script) when the key file is missing or has no passphrase.
set -euo pipefail
umask 077 # archives of keys and stores are private

xpass=${XPASS:-xpass}
command -v "$xpass" >/dev/null || { echo "error: $xpass not found (set XPASS=/path/to/xpass)" >&2; exit 1; }
command -v tar >/dev/null || { echo "error: tar not found" >&2; exit 1; }

echo "This is what xpass says needs backing up:"
echo
"$xpass" "$@" info --backup
echo

profile=$("$xpass" "$@" info | awk '$1 == "Profile" { print $2; exit }')
stamp=$(date +%Y%m%d-%H%M%S)
made=()

ask() { # ask QUESTION: default yes
	local reply
	read -r -p "$1 [Y/n] " reply || reply=n
	[[ -z $reply || $reply == [Yy]* ]]
}

for what in key store config; do
	ask "Back up the $what to ./xpass-$profile-$what-$stamp.tgz?" || continue

	# List first: if xpass refuses, no archive is created.
	paths=$("$xpass" "$@" info --backup --paths="$what") || { echo "skipped $what" >&2; continue; }
	if [[ -z $paths ]]; then
		echo "nothing to back up for $what"
		continue
	fi

	out="xpass-$profile-$what-$stamp.tgz"
	if [[ -e $out ]]; then
		echo "error: $out already exists" >&2
		exit 1
	fi
	# Write to a temporary name so a failure never leaves a partial archive.
	if printf '%s\n' "$paths" | tar -czf "$out.part" -T -; then
		mv "$out.part" "$out"
		made+=("$out")
		echo "created $out"
	else
		rm -f "$out.part"
		echo "error: tar failed for $what" >&2
		exit 1
	fi
done

echo
if ((${#made[@]} == 0)); then
	echo "No archives created."
	exit 0
fi
ls -l "${made[@]}"
echo
echo "Keep the key archive and the store archive in different places, and keep"
echo "your passphrase apart from both. Restore with: tar -xzf FILE -C /"
