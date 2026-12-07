package diag

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"os"
	"runtime"
	"strings"
)

// ErrorCode is a stable machine-readable error identifier shared by all clients.
type ErrorCode string

const (
	OK                  ErrorCode = "OK"
	ErrNotReady         ErrorCode = "ERR_NOT_READY"
	ErrVaultLocked      ErrorCode = "ERR_VAULT_LOCKED"
	ErrVaultBadPassword ErrorCode = "ERR_VAULT_BAD_PASSWORD"
	ErrVaultCorrupt     ErrorCode = "ERR_VAULT_CORRUPT"
	ErrSchemaInvalid    ErrorCode = "ERR_SCHEMA_INVALID"
	ErrSSHDial          ErrorCode = "ERR_SSH_DIAL"
	ErrSSHTimeout       ErrorCode = "ERR_SSH_TIMEOUT"
	ErrSSHProxy         ErrorCode = "ERR_SSH_PROXY"
	ErrSSHJump          ErrorCode = "ERR_SSH_JUMP"
	ErrSSHHostKey       ErrorCode = "ERR_SSH_HOSTKEY"
	ErrSSHAuth          ErrorCode = "ERR_SSH_AUTH"
	ErrSSHKeyParse      ErrorCode = "ERR_SSH_KEY_PARSE"
	ErrSSHKeyDeploy     ErrorCode = "ERR_SSH_KEY_DEPLOY"
	ErrSSHSession       ErrorCode = "ERR_SSH_SESSION"
	ErrSSHTunnel        ErrorCode = "ERR_SSH_TUNNEL"
	ErrSSHOps           ErrorCode = "ERR_SSH_OPS"
	ErrVaultSnapshot    ErrorCode = "ERR_VAULT_SNAPSHOT"
	ErrSFTPNotFound     ErrorCode = "ERR_SFTP_NOT_FOUND"
	ErrSFTPPermission   ErrorCode = "ERR_SFTP_PERMISSION"
	ErrSFTPIO           ErrorCode = "ERR_SFTP_IO"
	ErrSyncDisabled     ErrorCode = "ERR_SYNC_DISABLED"
	ErrSyncGateLocked   ErrorCode = "ERR_SYNC_GATE_LOCKED"
	ErrSyncPin          ErrorCode = "ERR_SYNC_PIN"
	ErrSyncAuth         ErrorCode = "ERR_SYNC_AUTH"
	ErrSyncNetwork      ErrorCode = "ERR_SYNC_NETWORK"
	ErrSyncParcel       ErrorCode = "ERR_SYNC_PARCEL"
	ErrUpdateCheck      ErrorCode = "ERR_UPDATE_CHECK"
	ErrRPCUnknown       ErrorCode = "ERR_RPC_UNKNOWN"
	ErrRPCArgs          ErrorCode = "ERR_RPC_ARGS"
	ErrInternal         ErrorCode = "ERR_INTERNAL"
)

// CodedError carries a structured code plus origin metadata.
type CodedError struct {
	Code    ErrorCode
	Domain  string
	Stage   string
	Message string
	Source  string
	Cause   error
}

func (e *CodedError) Error() string {
	if e == nil {
		return ""
	}
	msg := e.Message
	if e.Cause != nil {
		if msg == "" {
			msg = e.Cause.Error()
		} else {
			msg += ": " + e.Cause.Error()
		}
	}
	if msg == "" {
		msg = string(e.Code)
	}
	return msg
}

func (e *CodedError) Unwrap() error { return e.Cause }

func caller(skip int) string {
	_, file, line, ok := runtime.Caller(skip)
	if !ok {
		return ""
	}
	if i := strings.LastIndexAny(file, `/\`); i >= 0 {
		file = file[i+1:]
	}
	return fmt.Sprintf("%s:%d", file, line)
}

// New builds a coded error without a cause.
func New(code ErrorCode, domain, stage, msg string) *CodedError {
	return &CodedError{Code: code, Domain: domain, Stage: stage, Message: msg, Source: caller(2)}
}

// Wrap builds a coded error around err. A nil err yields nil.
func Wrap(code ErrorCode, domain, stage, msg string, err error) error {
	if err == nil {
		return nil
	}
	return &CodedError{Code: code, Domain: domain, Stage: stage, Message: msg, Source: caller(2), Cause: err}
}

// CodeOf returns the code of err, classifying common underlying errors when
// no CodedError is present in the chain.
func CodeOf(err error) ErrorCode {
	if err == nil {
		return OK
	}
	var ce *CodedError
	if errors.As(err, &ce) && ce.Code != "" {
		return ce.Code
	}
	if errors.Is(err, context.DeadlineExceeded) {
		return ErrSSHTimeout
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return ErrSSHTimeout
	}
	if errors.Is(err, fs.ErrNotExist) {
		return ErrSFTPNotFound
	}
	if errors.Is(err, fs.ErrPermission) || errors.Is(err, os.ErrPermission) {
		return ErrSFTPPermission
	}
	low := strings.ToLower(err.Error())
	switch {
	case strings.Contains(low, "vault is locked") || strings.Contains(low, "vault locked"):
		return ErrVaultLocked
	case strings.Contains(low, "wrong password") || strings.Contains(low, "bad password") || strings.Contains(low, "incorrect password"):
		return ErrVaultBadPassword
	case strings.Contains(low, "unable to authenticate") || strings.Contains(low, "no supported methods"):
		return ErrSSHAuth
	case strings.Contains(low, "host key") || strings.Contains(low, "hostkey"):
		return ErrSSHHostKey
	case strings.Contains(low, "i/o timeout") || strings.Contains(low, "timed out"):
		return ErrSSHTimeout
	case strings.Contains(low, "connection refused") || strings.Contains(low, "no such host"):
		return ErrSSHDial
	case strings.Contains(low, "unknown method"):
		return ErrRPCUnknown
	case strings.Contains(low, "invalid") && strings.Contains(low, "payload"):
		return ErrRPCArgs
	}
	return ErrInternal
}
