//go:build windows

package crypto

import (
	"bytes"
	"testing"
)

func TestWindowsDPAPILegacyEntropyFallback(t *testing.T) {
	masterKey := bytes.Repeat([]byte{0x42}, masterKeySize)
	legacyProt := &windowsDPAPIProtector{entropy: deriveLegacyAppMachineEntropy()}

	legacyWrapped, err := legacyProt.Protect(masterKey)
	if err != nil {
		t.Fatalf("legacyProt.Protect: %v", err)
	}

	defProt := NewDefaultProtector()
	got, err := defProt.Unprotect(legacyWrapped)
	if err != nil {
		t.Fatalf("NewDefaultProtector().Unprotect(legacyWrapped) failed: %v", err)
	}
	if !bytes.Equal(got, masterKey) {
		t.Fatal("unprotected masterKey mismatch")
	}

	freshWrapped, err := defProt.Protect(masterKey)
	if err != nil {
		t.Fatalf("defProt.Protect: %v", err)
	}
	if _, err := legacyProt.Unprotect(freshWrapped); err == nil {
		t.Fatal("new Protect output must use 1001SSH entropy and not unprotect with legacy entropy only")
	}
}
