package secrets

import (
	"errors"
	"strings"
	"testing"
)

const first, second = "first-secret-that-is-long-enough-0001", "second-secret-that-is-long-enough-002"

func box(t *testing.T, secret, previous string) *Box {
	t.Helper()
	b, err := New(secret, previous)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSecretsRoundTripAndSurviveAChangeOfKey(t *testing.T) {
	old := box(t, first, "")
	stored := old.Seal("signing key", "seed")
	if strings.Contains(stored, "seed") || stored == old.Seal("signing key", "seed") {
		t.Fatalf("not encrypted properly: %s", stored)
	}
	if v, reseal, err := old.Open("signing key", stored); v != "seed" || reseal || err != nil {
		t.Fatalf("got %q %v %v", v, reseal, err)
	}
	if _, _, err := box(t, second, "").Open("signing key", stored); !errors.Is(err, ErrWrongKey) {
		t.Fatalf("got %v", err)
	}
	changed := box(t, second, first)
	v, reseal, err := changed.Open("signing key", stored)
	if v != "seed" || !reseal || err != nil {
		t.Fatalf("got %q %v %v", v, reseal, err)
	}
	if _, _, err := box(t, second, "").Open("signing key", changed.Seal("signing key", v)); err != nil {
		t.Fatalf("still needs the old secret after saving again: %v", err)
	}
}

func TestSecretsCannotBeSwappedOrChanged(t *testing.T) {
	b := box(t, first, "")
	stored := b.Seal("channel 1", "https://example.test/hook")
	if _, _, err := b.Open("channel 2", stored); err == nil {
		t.Error("a secret opened under another label")
	}
	if _, _, err := b.Open("channel 1", stored[:len(stored)-2]+"AA"); err == nil {
		t.Error("a changed secret opened")
	}
}

func TestValuesFromBeforeEncryptionAreSavedAgain(t *testing.T) {
	if v, reseal, err := box(t, first, "").Open("x", "plain"); v != "plain" || !reseal || err != nil {
		t.Fatalf("got %q %v %v", v, reseal, err)
	}
	var none *Box
	if v, reseal, _ := none.Open("x", none.Seal("x", "plain")); v != "plain" || reseal {
		t.Fatalf("got %q %v", v, reseal)
	}
	if _, err := New("short", ""); err == nil {
		t.Error("a short secret was accepted")
	}
}

func TestASealIsOnlyGoodForWhatItWasMadeFor(t *testing.T) {
	old := box(t, first, "")
	seal := old.Attest("remove Flash from PC1")
	if strings.Contains(seal, "Flash") || !old.Attests("remove Flash from PC1", seal) {
		t.Fatalf("%q", seal)
	}
	for name, got := range map[string]bool{
		"other content":       old.Attests("remove Flash from PC2", seal),
		"no seal":             old.Attests("remove Flash from PC1", ""),
		"plain text":          old.Attests("remove Flash from PC1", "remove Flash from PC1"),
		"a changed seal":      old.Attests("remove Flash from PC1", seal[:len(seal)-2]+"AA"),
		"another secret":      box(t, second, "").Attests("remove Flash from PC1", seal),
		"an encrypted secret": old.Attests("signing key", old.Seal("signing key", "x")),
	} {
		if got {
			t.Errorf("%s was taken for a seal", name)
		}
	}
	if !box(t, second, first).Attests("remove Flash from PC1", seal) {
		t.Error("changing the secret made earlier approvals worthless, although the old one was given")
	}
}
