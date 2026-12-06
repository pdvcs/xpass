package cli

import (
	"crypto/rand"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/pdvcs/xpass/internal/backend"
	"github.com/pdvcs/xpass/internal/config"
	"github.com/pdvcs/xpass/internal/invite"
	"github.com/pdvcs/xpass/internal/store"
)

func init() { invite.ScryptN = 1 << 4 }

// The tests below model several computers as several profiles pointing at
// one store, as pq_test.go does. With the fake backend every profile can
// decrypt everything, which is enough to test how the member list is
// followed.

// teamStore makes profile "a" with members ra and rc, and profile "c" (the
// other computer) that has used the store once.
func teamStore(t *testing.T) (h *harness, dataDir, ra, rc string) {
	t.Helper()
	h = newHarness(t)
	ra, rc = newRecipient(t), newRecipient(t)
	h.mustRun("-p", "a", "init", ra, rc)
	dataDir = profileOf(t, "a").DataDir
	h.addLegacyProfile("c", dataDir, []string{ra, rc}, "")
	h.prompt.secrets = [][]byte{[]byte("pw")}
	h.mustRun("-p", "a", "add", "x")
	h.mustRun("-p", "c", "show", "x")
	if p := profileOf(t, "c"); p.KeyID == "" || p.RosterGen != 1 {
		t.Fatalf("first use not recorded: %+v", p)
	}
	return h, dataDir, ra, rc
}

// keyPayload splits the fake backend's key file into its recipients and the
// decrypted payload.
func keyPayload(t *testing.T, dataDir string) (head string, payload []byte) {
	t.Helper()
	data := mustRead(t, store.KeyFile(dataDir))
	head, body, _ := strings.Cut(string(data), "\n")
	return head, []byte(body)
}

func writeKeyPayload(t *testing.T, dataDir, head string, payload []byte) {
	t.Helper()
	if err := os.WriteFile(store.KeyFile(dataDir), append([]byte(head+"\n"), payload...), 0600); err != nil {
		t.Fatal(err)
	}
}

func TestMemberAddedElsewhereIsFollowed(t *testing.T) {
	h, dataDir, ra, rc := teamStore(t)
	rb := newRecipient(t)

	h.mustRun("-p", "a", "recipients", "add", "--force", "--name", "Bob", rb)
	h.warn.Reset()
	h.mustRun("-p", "c", "show", "x")
	if !strings.Contains(h.warn.String(), `Team change in profile "c": + Bob (`+recipientLabel("age", rb)+")") {
		t.Fatalf("no team change reported: %q", h.warn.String())
	}
	if p := profileOf(t, "c"); !slices.Equal(p.Recipients, []string{ra, rc, rb}) || p.RosterGen != 2 {
		t.Fatalf("c not updated: %+v", p)
	}
	h.warn.Reset()
	h.mustRun("-p", "c", "show", "x")
	if strings.Contains(h.warn.String(), "Team change") {
		t.Fatalf("reported twice: %q", h.warn.String())
	}

	// Entries c writes are encrypted to the new member too.
	h.prompt.secrets = [][]byte{[]byte("from c")}
	h.mustRun("-p", "c", "add", "y")
	for _, o := range objectsOf(t) {
		if head, _, _ := strings.Cut(string(mustRead(t, filepath.Join(dataDir, "objects", o))), "\n"); !strings.Contains(head, rb) {
			t.Fatalf("an entry is not encrypted to the new member: %q", head)
		}
	}

	// A change made from an outdated config keeps the member added elsewhere.
	h.addLegacyProfile("c", dataDir, []string{ra, rc}, profileOf(t, "c").KeyID)
	rd := newRecipient(t)
	h.mustRun("-p", "c", "recipients", "add", "--force", rd)
	if p := profileOf(t, "c"); !slices.Equal(p.Recipients, []string{ra, rc, rb, rd}) {
		t.Fatalf("recipients after a change from an outdated config: %v", shortList(p.Recipients))
	}
	out := h.mustRun("-p", "a", "team")
	if !strings.Contains(out, "Bob") || !strings.Contains(out, short(rd)) || !strings.Contains(out, fingerprint("age", rd)) || strings.Count(out, "\n") != 4 {
		t.Fatalf("team = %q", out)
	}
}

func TestRemovalElsewhereIsAccepted(t *testing.T) {
	h, _, ra, rc := teamStore(t)
	rb := newRecipient(t)
	h.mustRun("-p", "a", "recipients", "add", "--force", "--name", "Bob", rb)
	h.mustRun("-p", "c", "show", "x")
	oldID := profileOf(t, "c").KeyID

	if _, _, err := h.run("-p", "a", "team", "remove", "--force", "nobody"); err == nil || !strings.Contains(err.Error(), "not a member") {
		t.Fatalf("remove unknown: %v", err)
	}
	out := h.mustRun("-p", "a", "team", "remove", "--force", "bob")
	if !strings.Contains(out, "access to the shared folder") {
		t.Fatalf("remove output = %q", out)
	}
	h.warn.Reset()
	if got := h.mustRun("-p", "c", "show", "x"); got != "pw\n" {
		t.Fatalf("show after removal = %q", got)
	}
	p := profileOf(t, "c")
	if p.KeyID == oldID || p.KeyID != profileOf(t, "a").KeyID || !slices.Equal(p.Recipients, []string{ra, rc}) {
		t.Fatalf("c after removal: %+v", p)
	}
	if !strings.Contains(h.warn.String(), "- "+recipientLabel("age", rb)) {
		t.Fatalf("removal not reported: %q", h.warn.String())
	}
}

func TestRotationAddingUnseenMemberAsks(t *testing.T) {
	h, _, ra, rc := teamStore(t)
	rb, rd := newRecipient(t), newRecipient(t)
	h.mustRun("-p", "a", "recipients", "add", "--force", "--name", "Bob", rb)
	h.mustRun("-p", "c", "show", "x")
	// c misses both an addition and a removal.
	h.mustRun("-p", "a", "recipients", "add", "--force", "--name", "Dan", rd)
	h.mustRun("-p", "a", "team", "remove", "--force", "Bob")

	h.prompt.noTTY = true
	if _, _, err := h.run("-p", "c", "show", "x"); err == nil || !strings.Contains(err.Error(), "team accept") || !strings.Contains(err.Error(), "Dan") {
		t.Fatalf("no terminal: %v", err)
	}
	h.prompt.noTTY = false
	h.prompt.confirms = []bool{false}
	if _, _, err := h.run("-p", "c", "show", "x"); err == nil || !strings.Contains(err.Error(), "refused") {
		t.Fatalf("declined: %v", err)
	}
	if p := profileOf(t, "c"); !slices.Equal(p.Recipients, []string{ra, rc, rb}) {
		t.Fatal("a refused change was recorded")
	}
	h.prompt.confirms = []bool{true}
	if out := h.mustRun("-p", "c", "team", "accept"); !strings.Contains(out, "up to date") {
		t.Fatalf("accept = %q", out)
	}
	if p := profileOf(t, "c"); !slices.Equal(p.Recipients, []string{ra, rc, rd}) || p.KeyID != profileOf(t, "a").KeyID {
		t.Fatalf("c after accept: %+v", p)
	}
}

func TestForgedKeyFileIsRefused(t *testing.T) {
	h, dataDir, ra, rc := teamStore(t)
	head, _ := keyPayload(t, dataDir)

	master := make([]byte, 32)
	fakeOld := make([]byte, 32)
	rand.Read(master)
	rand.Read(fakeOld)
	body, _ := json.Marshal(map[string]any{
		"gen":     99,
		"members": []map[string]string{{"recipient": ra}, {"recipient": rc}, {"recipient": newRecipient(t)}},
		"prev":    [][]byte{fakeOld},
	})
	writeKeyPayload(t, dataDir, head, append(append([]byte{2}, master...), body...))
	if _, _, err := h.run("-p", "c", "show", "x"); err == nil || !strings.Contains(err.Error(), "does not show that it was made by someone") {
		t.Fatalf("forged key file: %v", err)
	}
}

func TestMemberListRollbackIsRefused(t *testing.T) {
	h, dataDir, _, _ := teamStore(t)
	before := mustRead(t, store.KeyFile(dataDir))
	h.mustRun("-p", "a", "recipients", "add", "--force", newRecipient(t))
	h.mustRun("-p", "c", "show", "x")

	os.WriteFile(store.KeyFile(dataDir), before, 0600)
	if _, _, err := h.run("-p", "c", "show", "x"); err == nil || !strings.Contains(err.Error(), "older than one this computer has already seen") {
		t.Fatalf("rolled-back member list: %v", err)
	}
}

func TestVersion1StoreIsUpgradedOnConfirmation(t *testing.T) {
	h, dataDir, ra, rc := teamStore(t)
	head, payload := keyPayload(t, dataDir)
	writeKeyPayload(t, dataDir, head, append([]byte{1}, payload[1:33]...))
	h.addLegacyProfile("a", dataDir, []string{ra, rc}, profileOf(t, "a").KeyID)
	// A computer that only ever used the version 1 store has no member list
	// generation on record.
	if _, err := config.Update(func(c *config.Config) error {
		p := c.Profiles["c"]
		p.RosterGen = 0
		c.Profiles["c"] = p
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	if out := h.mustRun("-p", "a", "team"); !strings.Contains(out, "does not keep its own member list") {
		t.Fatalf("team on a version 1 store = %q", out)
	}
	rb := newRecipient(t)
	h.prompt.confirms = []bool{true, false}
	if _, _, err := h.run("-p", "a", "recipients", "add", rb); err == nil || !strings.Contains(err.Error(), "aborted") {
		t.Fatalf("declined upgrade: %v", err)
	}
	if !strings.Contains(h.prompt.asked[len(h.prompt.asked)-1], "upgrades the store") {
		t.Fatalf("not asked about the upgrade: %q", h.prompt.asked)
	}
	if _, p := keyPayload(t, dataDir); p[0] != 1 {
		t.Fatal("a declined upgrade changed the key file")
	}
	h.prompt.confirms = []bool{true, true}
	h.mustRun("-p", "a", "recipients", "add", rb)
	if _, p := keyPayload(t, dataDir); p[0] != 2 {
		t.Fatal("key file not upgraded")
	}
	h.warn.Reset()
	h.mustRun("-p", "c", "show", "x")
	if !strings.Contains(h.warn.String(), "+ "+recipientLabel("age", rb)) {
		t.Fatalf("c after upgrade: %q", h.warn.String())
	}
}

var inviteCodeRE = regexp.MustCompile(`\n    ([a-z]+(?:-[a-z]+){6})\n`)

// inviteCode runs `team invite` and returns the code it prints.
func (h *harness) inviteCode(profile, name string, extra ...string) string {
	h.t.Helper()
	out := h.mustRun(append([]string{"-p", profile, "team", "invite", name}, extra...)...)
	m := inviteCodeRE.FindStringSubmatch(out)
	if m == nil {
		h.t.Fatalf("no code in %q", out)
	}
	return m[1]
}

// realTeam makes a store with the real age backend, owned by "alice".
func realTeam(t *testing.T) (h *harness, dataDir string) {
	t.Helper()
	h = newHarness(t)
	h.realBackend = true
	dataDir = filepath.Join(h.home, "sync", "Team")
	h.mustRun("-p", "alice", "init", "-d", dataDir, "--name", "Alice")
	h.prompt.secrets = [][]byte{[]byte("from alice")}
	h.mustRun("-p", "alice", "add", "shared/a")
	return h, dataDir
}

func TestJoinWithInviteCode(t *testing.T) {
	h, dataDir := realTeam(t)
	code := h.inviteCode("alice", "Bob")
	if out := h.mustRun("-p", "alice", "team", "invites"); !strings.Contains(out, "Bob") || !strings.Contains(out, "waiting") {
		t.Fatalf("invites = %q", out)
	}
	if _, _, err := h.run("-p", "alice", "team", "invite", "bob"); err == nil || !strings.Contains(err.Error(), "already an invite") {
		t.Fatalf("second invite: %v", err)
	}

	// Typed with spaces, in capitals and shortened.
	var typed []string
	for _, w := range strings.Split(code, "-") {
		if len(w) > 4 {
			w = w[:4]
		}
		typed = append(typed, strings.ToUpper(w))
	}
	h.prompt.secrets = [][]byte{[]byte(strings.Join(typed, " "))}
	out := h.mustRun("-p", "bob", "join", "-d", dataDir, "--no-wait")
	if !strings.Contains(out, "Creating a key") || !strings.Contains(out, "Asked to join") || !strings.Contains(out, "again to finish") {
		t.Fatalf("join = %q", out)
	}
	if cfg, _ := config.LoadConfig(); cfg.Profiles["bob"].DataDir != "" {
		t.Fatal("profile created before approval")
	}
	// Running it again before approval does not ask for the code again.
	if out := h.mustRun("-p", "bob", "join", "-d", dataDir, "--no-wait"); !strings.Contains(out, "Continuing") {
		t.Fatalf("second join = %q", out)
	}

	if out := h.mustRun("-p", "alice", "team", "invites"); !strings.Contains(out, "answered") {
		t.Fatalf("invites = %q", out)
	}
	h.prompt.confirms = []bool{true}
	out = h.mustRun("-p", "alice", "team", "approve")
	if !strings.Contains(out, "Added Bob") {
		t.Fatalf("approve = %q", out)
	}
	if last := h.prompt.asked[len(h.prompt.asked)-1]; !regexp.MustCompile(`Add Bob \([0-9a-f]{4}(-[0-9a-f]{4}){4}  age1pq1`).MatchString(last) {
		t.Fatalf("approve asked %q", last)
	}
	if left, _ := os.ReadDir(invite.Dir(dataDir)); len(left) != 0 {
		t.Fatalf("invite files left: %v", left)
	}

	out = h.mustRun("-p", "bob", "join", "-d", dataDir)
	if !strings.Contains(out, "Joined the store") || !regexp.MustCompile(`Alice \([0-9a-f]{4}(-[0-9a-f]{4}){4}  age1pq1`).MatchString(out) || !regexp.MustCompile(`Bob \([0-9a-f]{4}(-[0-9a-f]{4}){4}  age1pq1`).MatchString(out) || !strings.Contains(out, "(you)") {
		t.Fatalf("join after approval = %q", out)
	}
	bob, alice := profileOf(t, "bob"), profileOf(t, "alice")
	if bob.KeyID != alice.KeyID || !slices.Equal(bob.Recipients, alice.Recipients) || len(bob.Recipients) != 2 || bob.RosterGen != alice.RosterGen {
		t.Fatalf("bob %+v\nalice %+v", bob, alice)
	}
	if got := h.mustRun("-p", "bob", "show", "shared/a"); got != "from alice\n" {
		t.Fatalf("bob reads %q", got)
	}
	h.prompt.secrets = [][]byte{[]byte("from bob")}
	h.mustRun("-p", "bob", "add", "shared/b")
	if got := h.mustRun("-p", "alice", "show", "shared/b"); got != "from bob\n" {
		t.Fatalf("alice reads %q", got)
	}
	// The code was used up.
	h.prompt.secrets = [][]byte{[]byte(code)}
	if _, _, err := h.run("-p", "bob2", "join", "-d", dataDir, "--no-wait"); err == nil || !strings.Contains(err.Error(), "no invite for this code") {
		t.Fatalf("reused code: %v", err)
	}
}

func TestJoinWaitsForApproval(t *testing.T) {
	h, dataDir := realTeam(t)
	code := h.inviteCode("alice", "Bob")
	approved := false
	h.joinWait = func() {
		if approved {
			return
		}
		approved = true
		h.joinWait = nil
		h.mustRun("-p", "alice", "team", "approve", "--force")
	}
	h.prompt.secrets = [][]byte{[]byte(code)}
	out := h.mustRun("-p", "bob", "join", "-d", dataDir)
	if !approved || !strings.Contains(out, "Joined the store") {
		t.Fatalf("join = %q", out)
	}
	if got := h.mustRun("-p", "bob", "show", "shared/a"); got != "from alice\n" {
		t.Fatalf("bob reads %q", got)
	}
}

func TestLeakedInviteCode(t *testing.T) {
	h, dataDir := realTeam(t)
	code := h.inviteCode("alice", "Bob")
	for _, who := range []string{"bob", "eve"} {
		h.prompt.secrets = [][]byte{[]byte(code)}
		h.mustRun("-p", who, "join", "-d", dataDir, "--no-wait")
	}
	if _, _, err := h.run("-p", "alice", "team", "approve", "--force"); err == nil || !strings.Contains(err.Error(), "leaked") {
		t.Fatalf("approve of a leaked code: %v", err)
	}
	if p := profileOf(t, "alice"); len(p.Recipients) != 1 {
		t.Fatalf("someone was added: %d recipients", len(p.Recipients))
	}
	if out := h.mustRun("-p", "alice", "team", "invites"); !strings.Contains(out, "No pending invites") {
		t.Fatalf("invites after leak = %q", out)
	}
}

func TestInviteRefusals(t *testing.T) {
	h, dataDir := realTeam(t)

	for code, want := range map[string]string{
		"just three words": "7 words",
		"abandon ability able about above absent absorb": "does not check out",
	} {
		h.prompt.secrets = [][]byte{[]byte(code)}
		_, _, err := h.run("-p", "bob", "join", "-d", dataDir, "--no-wait")
		if err == nil || (want != "" && !strings.Contains(err.Error(), want)) {
			t.Fatalf("code %q: %v", code, err)
		}
	}
	// A valid code nobody made.
	c, _ := invite.New()
	h.prompt.secrets = [][]byte{[]byte(c.String())}
	if _, _, err := h.run("-p", "bob", "join", "-d", dataDir, "--no-wait"); err == nil || !strings.Contains(err.Error(), "no invite for this code") {
		t.Fatalf("unknown code: %v", err)
	}

	// An invite that expired before it was approved.
	code := h.inviteCode("alice", "Bob", "--expires", "1m")
	h.prompt.secrets = [][]byte{[]byte(code)}
	h.mustRun("-p", "bob", "join", "-d", dataDir, "--no-wait")
	invs, _ := loadInvites("alice")
	invs[0].Expires = time.Now().Add(-time.Minute)
	saveInvites("alice", invs)
	if out := h.mustRun("-p", "alice", "team", "approve", "--force"); !strings.Contains(out, "expired") {
		t.Fatalf("approve of an expired invite = %q", out)
	}
	if p := profileOf(t, "alice"); len(p.Recipients) != 1 {
		t.Fatal("expired invite was approved")
	}

	// Withdrawing an invite.
	h.inviteCode("alice", "Carol")
	if out := h.mustRun("-p", "alice", "team", "invites", "--cancel", "carol"); !strings.Contains(out, "Withdrew") {
		t.Fatalf("cancel = %q", out)
	}
	if left, _ := os.ReadDir(invite.Dir(dataDir)); len(left) != 0 {
		t.Fatalf("files left after cancel: %v", left)
	}

	for _, bad := range []string{"", " Bob", "Bo\nb"} {
		if _, _, err := h.run("-p", "alice", "team", "invite", bad); err == nil {
			t.Errorf("name %q accepted", bad)
		}
	}
	if _, _, err := h.run("-p", "alice", "team", "invite", "Bob", "--expires", "30d"); err == nil {
		t.Error("too long an expiry accepted")
	}
}

func TestInviteForAnotherStoreIsRefused(t *testing.T) {
	h, dataDir := realTeam(t)
	// An invite in the folder that was made for a different store key, by
	// someone who knows the code but not the store.
	c, _ := invite.New()
	secret, _ := invite.Stretch(c)
	keys, _ := invite.Derive(secret)
	if err := keys.WriteInvite(dataDir, "0000", time.Now().Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	h.prompt.secrets = [][]byte{[]byte(c.String())}
	h.mustRun("-p", "bob", "join", "-d", dataDir, "--no-wait")

	identity, _, err := backend.OpenKeyFile("bob", mustKeyPath(t, "bob"), h.prompt.Passphrase)
	if err != nil {
		t.Fatal(err)
	}
	pq, _, _ := backend.RecipientsOf(identity)
	h.mustRun("-p", "alice", "recipients", "add", "--force", pq[0])

	if _, _, err := h.run("-p", "bob", "join", "-d", dataDir); err == nil || !strings.Contains(err.Error(), "not the one the invite was made for") {
		t.Fatalf("join with a foreign invite: %v", err)
	}
	if cfg, _ := config.LoadConfig(); cfg.Profiles["bob"].DataDir != "" {
		t.Fatal("profile created")
	}
}

func TestInvitesNeedAge(t *testing.T) {
	h := newHarness(t)
	if _, err := config.Update(func(c *config.Config) error {
		c.Profiles["g"] = config.Profile{Backend: "gpg", Recipients: []string{"me@example.com"}, DataDir: filepath.Join(h.home, "g")}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	for _, args := range [][]string{{"team", "invite", "Bob"}, {"team", "approve"}} {
		if _, _, err := h.run(append([]string{"-p", "g"}, args...)...); err == nil || !strings.Contains(err.Error(), "age backend") {
			t.Errorf("%v on gpg: %v", args, err)
		}
	}
	if _, _, err := h.run("-p", "g2", "join", "-b", "gpg", "-d", h.home); err == nil || !strings.Contains(err.Error(), "age backend") {
		t.Errorf("join -b gpg without recipients: %v", err)
	}
}
