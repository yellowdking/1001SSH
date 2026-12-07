package vault

import (
	"time"

	"github.com/yellowdking/GravitySSH/core/diag"
)

const diagDomain = "vault"

// recInfo records a non-sensitive vault lifecycle event. detail must never
// contain secrets (passwords, keys, passphrases, tokens).
func recInfo(stage string, start time.Time, detail string) {
	diag.DefaultRecorder().RecordInfo(diagDomain, stage, sinceMs(start), detail)
}

// recErr records a vault error (message only; callers never put secrets in errors).
func recErr(stage string, start time.Time, err error) error {
	if err != nil {
		diag.DefaultRecorder().RecordError(diagDomain, stage, sinceMs(start), err)
	}
	return err
}

func sinceMs(start time.Time) int64 {
	if start.IsZero() {
		return 0
	}
	return time.Since(start).Milliseconds()
}
