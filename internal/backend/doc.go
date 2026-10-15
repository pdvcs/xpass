// Package backend encrypts and decrypts the data xpass stores. There are two
// implementations behind the Backend interface: age, built in, with the key in
// a passphrase-protected file, and gpg, which runs the gpg binary so that
// gpg-agent and smartcards work.
//
// Backends never talk to the terminal: the age backend is given a function to
// ask for the passphrase.
package backend
