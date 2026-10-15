// Package config reads and writes xpass's config file (profiles, prompt
// settings) and works out where its files live: the config directory, the age
// key of a profile, the default data directory and the local state directory.
//
// Changes to the file go through Update, which locks it and re-reads it, so
// several xpass processes cannot overwrite each other's changes.
package config
