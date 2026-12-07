package sshclient

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/pkg/sftp"
	"github.com/yellowdking/GravitySSH/core/diag"
)

const (
	diagDomainSSH    = "ssh"
	diagDomainSFTP   = "sftp"
	diagDomainTunnel = "tunnel"
	diagDomainOps    = "ops"
)

func diagMs(start time.Time) int64 {
	if start.IsZero() {
		return 0
	}
	return time.Since(start).Milliseconds()
}

// diagInfo records a non-error lifecycle event. detail must never contain secrets.
func diagInfo(domain, stage string, start time.Time, detail string) {
	diag.DefaultRecorder().RecordInfo(domain, stage, diagMs(start), detail)
}

// codedErr attaches code/domain/stage to err (keeping its text unchanged) unless the chain is
// already coded, records it, and returns the possibly wrapped error.
func codedErr(code diag.ErrorCode, domain, stage string, start time.Time, err error) error {
	if err == nil {
		return nil
	}
	var ce *diag.CodedError
	if !errors.As(err, &ce) {
		err = diag.Wrap(code, domain, stage, "", err)
	}
	diag.DefaultRecorder().RecordError(domain, stage, diagMs(start), err)
	return err
}

// dialErrCode classifies a connect failure. fallback is used when no better signal exists.
func dialErrCode(err error, fallback diag.ErrorCode) diag.ErrorCode {
	if err == nil {
		return fallback
	}
	low := strings.ToLower(err.Error())
	switch {
	case errors.Is(err, context.DeadlineExceeded) || strings.Contains(low, "i/o timeout") || strings.Contains(low, "timed out"):
		return diag.ErrSSHTimeout
	case strings.Contains(low, "主机密钥") || strings.Contains(low, "host key") || strings.Contains(low, "known_hosts"):
		return diag.ErrSSHHostKey
	case strings.Contains(low, "unable to authenticate") || strings.Contains(low, "no supported methods"):
		return diag.ErrSSHAuth
	}
	return fallback
}

// sftpErrCode classifies an SFTP operation failure.
func sftpErrCode(err error) diag.ErrorCode {
	var st *sftp.StatusError
	switch {
	case errors.Is(err, os.ErrNotExist):
		return diag.ErrSFTPNotFound
	case errors.Is(err, os.ErrPermission):
		return diag.ErrSFTPPermission
	case errors.As(err, &st):
		switch st.Code {
		case 2: // SSH_FX_NO_SUCH_FILE
			return diag.ErrSFTPNotFound
		case 3: // SSH_FX_PERMISSION_DENIED
			return diag.ErrSFTPPermission
		}
	}
	return diag.ErrSFTPIO
}

func diagDetailf(format string, args ...any) string { return fmt.Sprintf(format, args...) }
