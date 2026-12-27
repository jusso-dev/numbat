package protocol

import (
	"strings"
	"testing"
	"time"
)

func TestKeyContinuityFollowsOnlyEndorsedRotations(t *testing.T) {
	now := time.Now().UTC()
	keys := make([]*SigningKeyPair, 4)
	for i := range keys {
		k, err := GenerateSigningKeyPair()
		if err != nil {
			t.Fatal(err)
		}
		keys[i] = k
	}
	var chain []SigningKeyEndorsement
	for i := 0; i < 2; i++ {
		e, err := EndorseNextKey(keys[i], keys[i+1].PublicKey, now)
		if err != nil {
			t.Fatal(err)
		}
		chain = append(chain, e)
	}
	pinned, latest, attacker := keys[0].PublicKeyBase64(), keys[2].PublicKeyBase64(), keys[3]

	if err := VerifyKeyContinuity(pinned, latest, chain); err != nil {
		t.Fatalf("an agent offline for two rotations should catch up: %v", err)
	}
	if err := VerifyKeyContinuity(pinned, latest, chain[1:]); err == nil {
		t.Fatal("a chain with a missing link was accepted")
	}

	// Someone who controls the server but not the old key tries to introduce their own.
	forged, _ := EndorseNextKey(attacker, attacker.PublicKey, now)
	forged.PreviousPublicKeyB64 = pinned
	if err := VerifyKeyContinuity(pinned, attacker.PublicKeyBase64(), []SigningKeyEndorsement{forged}); err == nil {
		t.Fatal("a forged endorsement was accepted")
	}
	loop, _ := EndorseNextKey(keys[0], keys[0].PublicKey, now)
	if err := VerifyKeyContinuity(pinned, latest, []SigningKeyEndorsement{loop}); err == nil {
		t.Fatal("a looping chain was accepted")
	}
}

func TestHardeningScriptsAreSafeByConstruction(t *testing.T) {
	for _, id := range HardeningScriptIDs() {
		s, _ := LookupHardeningScript(id)
		// New-Item -Force on an existing registry key silently deletes the policy already stored there.
		if strings.Contains(s.PowerShell, "New-Item ") && !strings.Contains(s.PowerShell, "if (-not (Test-Path $key))") {
			t.Errorf("%s can clear an existing policy key", id)
		}
	}
	bl, _ := LookupHardeningScript("enable_bitlocker")
	if strings.Index(bl.PowerShell, "BackupToAAD-BitLockerKeyProtector") > strings.Index(bl.PowerShell, "Enable-BitLocker") {
		t.Error("BitLocker must escrow the recovery password before it encrypts")
	}
	seen := map[string]bool{}
	for _, r := range ASRBaseline() {
		if len(r.GUID) != 36 || seen[r.GUID] || (r.Mode != "Enabled" && r.Mode != "AuditMode") {
			t.Errorf("bad ASR rule %+v", r)
		}
		seen[r.GUID] = true
	}
}
