package backend

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"
)

// newGnupgHome returns a short-lived GNUPGHOME. It is created directly under
// the temp dir because gpg-agent's socket path has a tight length limit.
func newGnupgHome(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "xg")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		exec.Command("gpgconf", "--homedir", dir, "--kill", "all").Run()
		os.RemoveAll(dir)
	})
	return dir
}

func gpgCmd(t *testing.T, home string, stdin string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("gpg", append([]string{"--homedir", home, "--batch"}, args...)...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("gpg %v: %v", args, err)
	}
	return out
}

func TestGPGRoundTripWithUntrustedRecipient(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("gpg-agent sockets are not exercised on Windows")
	}
	if _, err := exec.LookPath("gpg"); err != nil {
		t.Skip("gpg not installed")
	}

	owner := newGnupgHome(t)
	gpgCmd(t, owner, "", "--passphrase", "", "--pinentry-mode", "loopback",
		"--quick-gen-key", "xpass-test@example.invalid", "default", "default", "never")
	pub := gpgCmd(t, owner, "", "--export", "--armor", "xpass-test@example.invalid")

	// A second keyring that has the public key imported but never trusted it,
	// like a user encrypting to a colleague's key.
	other := newGnupgHome(t)
	gpgCmd(t, other, string(pub), "--import")

	t.Setenv("GNUPGHOME", other)
	b := NewGPGBackend("")
	ct, err := b.Encrypt([]byte("hello"), []string{"xpass-test@example.invalid"})
	if err != nil {
		t.Fatalf("encrypt to untrusted recipient: %v", err)
	}
	if _, err := b.Decrypt(ct); err == nil {
		t.Fatal("decrypt succeeded without the private key")
	}

	t.Setenv("GNUPGHOME", owner)
	got, err := b.Decrypt(ct)
	if err != nil || string(got) != "hello" {
		t.Fatalf("decrypt = %q, %v", got, err)
	}
}

func TestGPGMissingBinary(t *testing.T) {
	b := NewGPGBackend("definitely-not-a-real-gpg-binary")
	_, err := b.Encrypt([]byte("x"), []string{"a@b"})
	if err == nil || !strings.Contains(err.Error(), "gpg_program") {
		t.Fatalf("err = %v, want a hint about gpg_program", err)
	}
}

func TestGPGNoRecipients(t *testing.T) {
	if _, err := NewGPGBackend("").Encrypt([]byte("x"), nil); err == nil {
		t.Fatal("expected error")
	}
}

func TestLimitedBuffer(t *testing.T) {
	l := &limitedBuffer{max: 4}
	if _, err := l.Write([]byte("abcd")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write([]byte("e")); err == nil {
		t.Fatal("write past limit succeeded")
	}
}
