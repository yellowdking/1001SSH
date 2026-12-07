package sshclient

import (
	"time"

	"github.com/yellowdking/GravitySSH/core/diag"
)

// kdInfo records a key-deploy stage event (never include secrets in detail).
func kdInfo(stage string, start time.Time, detail string) {
	diag.DefaultRecorder().RecordInfo("ssh", stage, time.Since(start).Milliseconds(), detail)
}

// kdFail records a key-deploy stage failure and returns err wrapped with code,
// preserving the original error text.
func kdFail(stage string, start time.Time, code diag.ErrorCode, err error) error {
	if err == nil {
		return nil
	}
	w := diag.Wrap(code, "ssh", stage, "", err)
	diag.DefaultRecorder().RecordError("ssh", stage, time.Since(start).Milliseconds(), w)
	return w
}
