package protocol

import (
	"testing"
	"time"
)

func TestSignAndVerifyTask(t *testing.T) {
	kp, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("GenerateSigningKeyPair failed: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	manifest := &SignedTaskManifest{
		ProtocolVersion: ProtocolVersion,
		TaskID:          "task-001",
		JobID:           "job-001",
		DeviceID:        "dev-win-01",
		ActionType:      ActionWingetUpgrade,
		PackageID:       "Google.Chrome",
		PackageName:     "Google Chrome",
		TargetVersion:   "131.0.6778.205",
		CommandPreview:  "winget upgrade --id Google.Chrome --exact --silent --accept-package-agreements",
		DryRun:          false,
		IssuedAt:        now,
		ExpiresAt:       now.Add(15 * time.Minute),
		ApprovedBy:      "approver@southerncross.gov.au",
	}

	if err := SignTask(manifest, kp.PrivateKey); err != nil {
		t.Fatalf("SignTask failed: %v", err)
	}
	if err := VerifyTask(manifest, kp.PublicKey, now.Add(1*time.Minute)); err != nil {
		t.Fatalf("VerifyTask should succeed for valid manifest: %v", err)
	}

	// Tampering with command preview must fail verification.
	tampered := *manifest
	tampered.CommandPreview = "powershell -enc evil"
	if err := VerifyTask(&tampered, kp.PublicKey, now.Add(1*time.Minute)); err == nil {
		t.Fatal("VerifyTask should reject tampered CommandPreview")
	}

	// Expired manifest must fail verification.
	if err := VerifyTask(manifest, kp.PublicKey, now.Add(20*time.Minute)); err == nil {
		t.Fatal("VerifyTask should reject expired manifest")
	}

	// Disallowed action type must fail even if signed.
	badAction := *manifest
	badAction.ActionType = "arbitrary_shell"
	_ = SignTask(&badAction, kp.PrivateKey)
	if err := VerifyTask(&badAction, kp.PublicKey, now.Add(1*time.Minute)); err == nil {
		t.Fatal("VerifyTask should reject disallowed action types")
	}

	// Seed round-trip produces identical key pair.
	kp2, err := KeyPairFromSeedBase64(kp.SeedBase64())
	if err != nil {
		t.Fatalf("KeyPairFromSeedBase64 failed: %v", err)
	}
	if kp2.PublicKeyBase64() != kp.PublicKeyBase64() {
		t.Fatalf("round-trip public key mismatch: got %s want %s", kp2.PublicKeyBase64(), kp.PublicKeyBase64())
	}
}

func TestVerifyTaskRejectsPerFieldTamperingAndWrongKeys(t *testing.T) {
	kp1, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("keygen1: %v", err)
	}
	kp2, err := GenerateSigningKeyPair()
	if err != nil {
		t.Fatalf("keygen2: %v", err)
	}

	now := time.Now().UTC().Truncate(time.Second)
	base := SignedTaskManifest{
		ProtocolVersion: ProtocolVersion,
		TaskID:          "task-sec-01",
		JobID:           "job-sec-01",
		DeviceID:        "dev-win-01",
		ActionType:      ActionMSIInstall,
		PackageID:       "7zip.7zip",
		PackageName:     "7-Zip",
		TargetVersion:   "24.09",
		DownloadURL:     "https://packages.southerncross.internal/7z2409.msi",
		ExpectedSHA256:  "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
		BenchmarkFixID:  "",
		CommandPreview:  "msiexec /i 7z2409.msi /qn",
		DryRun:          true,
		IssuedAt:        now,
		ExpiresAt:       now.Add(15 * time.Minute),
		ApprovedBy:      "david.patel@southerncross.gov.au",
	}
	if err := SignTask(&base, kp1.PrivateKey); err != nil {
		t.Fatalf("SignTask: %v", err)
	}

	// Wrong verification key must fail.
	if err := VerifyTask(&base, kp2.PublicKey, now.Add(time.Minute)); err == nil {
		t.Fatal("expected VerifyTask to reject manifest verified with wrong Ed25519 public key")
	}

	// Tampering with every security-critical field must break signature verification.
	mutations := map[string]func(*SignedTaskManifest){
		"DeviceID":      func(m *SignedTaskManifest) { m.DeviceID = "dev-win-99" },
		"PackageID":     func(m *SignedTaskManifest) { m.PackageID = "Evil.Pkg" },
		"TargetVersion": func(m *SignedTaskManifest) { m.TargetVersion = "1.0.0" },
		"DownloadURL":   func(m *SignedTaskManifest) { m.DownloadURL = "https://attacker.example/evil.msi" },
		"ExpectedSHA256": func(m *SignedTaskManifest) {
			m.ExpectedSHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
		},
		"BenchmarkFixID": func(m *SignedTaskManifest) { m.BenchmarkFixID = "disable_smbv1" },
		"DryRun":         func(m *SignedTaskManifest) { m.DryRun = false },
		"ExpiresAt":      func(m *SignedTaskManifest) { m.ExpiresAt = now.Add(24 * time.Hour) },
		"ApprovedBy":     func(m *SignedTaskManifest) { m.ApprovedBy = "spoofed@example.com" },
		"EmptySignature": func(m *SignedTaskManifest) { m.SignatureB64 = "" },
		"BadBase64":      func(m *SignedTaskManifest) { m.SignatureB64 = "%%%not-base64%%%" },
	}
	for name, mutate := range mutations {
		cp := base
		mutate(&cp)
		if err := VerifyTask(&cp, kp1.PublicKey, now.Add(time.Minute)); err == nil {
			t.Errorf("expected VerifyTask to reject tampered field %s", name)
		}
	}

	// Invalid seed and public key decoding must return clean errors.
	if _, err := KeyPairFromSeedBase64("not-a-valid-seed"); err == nil {
		t.Fatal("expected KeyPairFromSeedBase64 to reject invalid seed")
	}
	if _, err := DecodePublicKeyBase64("short"); err == nil {
		t.Fatal("expected DecodePublicKeyBase64 to reject short key")
	}
}
