package vault

import (
	"strings"
	"testing"

	"github.com/yellowdking/GravitySSH/core/diag"
)

func TestVaultLifecycleDiagEventsAndCodes(t *testing.T) {
	diag.DefaultRecorder().Clear()
	s, p := openLegacyStore(t)
	if err := s.SetPassword("", "topsecretpw"); err != nil {
		t.Fatal(err)
	}
	if err := s.Lock(); err != nil {
		t.Fatal(err)
	}
	err := s.Unlock("wrong-password-xyz")
	if err == nil || diag.CodeOf(err) != diag.ErrVaultBadPassword {
		t.Fatalf("expected bad password code, got %v (%s)", err, diag.CodeOf(err))
	}
	if err := s.Unlock("topsecretpw"); err != nil {
		t.Fatal(err)
	}
	if err := s.LockBiometric(); err != nil {
		t.Fatal(err)
	}
	if err := s.Unlock("topsecretpw"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GenerateSSHKey("k", "ed25519", "", ""); err != nil {
		t.Fatal(err)
	}
	_ = p
	txt := diag.DefaultRecorder().ExportText(0)
	for _, want := range []string{"create", "lock", "unlock", "key-generate", "set-password"} {
		if !strings.Contains(txt, want) {
			t.Errorf("missing diag stage %q in:\n%s", want, txt)
		}
	}
	for _, secret := range []string{"topsecretpw", "wrong-password-xyz"} {
		if strings.Contains(txt, secret) {
			t.Fatalf("diag leaked %q", secret)
		}
	}
}

func TestLockBiometricWithoutPasswordAndUnlock(t *testing.T) {
	s, _ := openLegacyStore(t)
	if err := s.Lock(); err == nil || diag.CodeOf(err) != diag.ErrVaultLocked {
		t.Fatalf("Lock without password should fail with ErrVaultLocked, got %v", err)
	}
	if err := s.LockBiometric(); err != nil {
		t.Fatal(err)
	}
	if !s.IsLocked() {
		t.Fatal("expected locked")
	}
	if err := s.Unlock(""); err != nil {
		t.Fatalf("keychain-mode unlock failed: %v", err)
	}
}
