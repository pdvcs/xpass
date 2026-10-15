// Package store is the password store itself: one encrypted file per entry,
// with the entry's name encrypted too, an authentication code on every entry
// that binds it to its name and a counter, locking so several processes can
// share a store, and re-encryption for changing recipients.
//
// The on-disk format, the guarantees and the threat model are specified in
// docs/format.md, which is the authority; read it before changing this package.
package store
