package syncsvc

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/vault"
	synccrypto "github.com/yellowdking/synctool/sdk/go/crypto"
	"github.com/yellowdking/synctool/sdk/go/envelope"
)

// Built-in default relay configuration (overridable via -ldflags or SYNCTOOL_DEFAULT_RELAY_URI).
var (
	defaultRelayEndpoint  = "https://62.234.66.51:36125"
	defaultRelaySPKIPin   = "18f6783428fa59c878547fdd29b5de971c8b67d8ba5c129bcad3234568a32b27"
	defaultRelayAccessKey = "TdyFyMyOVAIGxkX6c8UYarIMl_lk2G8vgjvZBk9Wzwg"

	// ErrRelayDisabled is returned when no custom relay is configured and the official relay has not been unlocked.
	ErrRelayDisabled = errors.New("未配置同步中继")
	// ErrWrongUnlockCode is returned when the 7-tap official relay unlock passphrase does not match.
	ErrWrongUnlockCode = errors.New("口令错误")

	// SHA-256 digest of the official relay unlock passphrase.
	officialRelayUnlockCodeSHA256 = [32]byte{
		0x95, 0xeb, 0xb2, 0xc1, 0x4f, 0x04, 0x38, 0x04,
		0x63, 0xcf, 0xcb, 0x9a, 0x7d, 0x31, 0x44, 0x2c,
		0xe5, 0x75, 0x59, 0x2a, 0x1b, 0xe8, 0x59, 0xfd,
		0xad, 0x90, 0x60, 0x22, 0x2e, 0xe4, 0x73, 0x86,
	}
)

func verifyOfficialUnlockCode(code string) bool {
	trimmed := strings.TrimSpace(code)
	if trimmed == "" {
		return false
	}
	sum := sha256.Sum256([]byte(trimmed))
	matched := subtle.ConstantTimeCompare(sum[:], officialRelayUnlockCodeSHA256[:]) == 1
	clear(sum[:])
	return matched
}

var (
	errVaultLocked                = errors.New("配置文件已锁定，请先输入解锁密码")
	errRelayDisabled              = ErrRelayDisabled
	errInvalidUnlockCode          = ErrWrongUnlockCode
	verifyOfficialRelayUnlockCode = verifyOfficialUnlockCode
)

// BuiltInRelayProfile constructs the built-in default RelayProfile, honoring SYNCTOOL_DEFAULT_RELAY_URI if set.
func BuiltInRelayProfile() (*envelope.RelayProfile, error) {
	if envURI := strings.TrimSpace(os.Getenv("SYNCTOOL_DEFAULT_RELAY_URI")); envURI != "" {
		return envelope.ParseRelayURI(envURI)
	}
	origin, err := synccrypto.CanonicalRelayOrigin(defaultRelayEndpoint)
	if err != nil {
		return nil, envelope.NewError(envelope.ErrCodeURIInvalid, false, 0, err.Error(), nil)
	}
	var pins []string
	tlsMode := envelope.TLSModeSystemCA
	if strings.TrimSpace(defaultRelaySPKIPin) != "" {
		pins, err = envelope.ParseSPKIPins(defaultRelaySPKIPin)
		if err != nil {
			return nil, err
		}
		tlsMode = envelope.TLSModeSPKIPin
	}
	prof := &envelope.RelayProfile{
		RelayID:   synccrypto.DeriveRelayID(origin),
		Endpoint:  origin,
		AccessKey: defaultRelayAccessKey,
		TLSMode:   tlsMode,
		SPKIPins:  pins,
		IsDefault: true,
	}
	if err := prof.SyncPins(); err != nil {
		return nil, err
	}
	return prof, nil
}

// ResolveActiveRelay returns the user's custom RelayProfile (mode="custom") if configured in VaultSyncKeyStore,
// the built-in default RelayProfile (mode="default") when OfficialRelayUnlocked is true,
// or (nil, "disabled", nil) by default so out-of-the-box clients never contact the official relay.
func ResolveActiveRelay(ks *vault.VaultSyncKeyStore) (*envelope.RelayProfile, string, error) {
	if ks != nil {
		custom, err := ks.GetCustomRelay()
		if err != nil {
			return nil, "", err
		}
		if custom != nil {
			origin, oErr := synccrypto.CanonicalRelayOrigin(custom.Endpoint)
			if oErr != nil {
				return nil, "", envelope.NewError(envelope.ErrCodeURIInvalid, false, 0, oErr.Error(), nil)
			}
			custom.Endpoint = origin
			if custom.RelayID == "" {
				custom.RelayID = synccrypto.DeriveRelayID(origin)
			}
			if err := custom.SyncPins(); err != nil {
				return nil, "", err
			}
			return custom, "custom", nil
		}
		unlocked, err := ks.IsOfficialRelayUnlocked()
		if err != nil {
			return nil, "", err
		}
		if unlocked {
			def, err := BuiltInRelayProfile()
			if err != nil {
				return nil, "", err
			}
			return def, "default", nil
		}
	}
	return nil, "disabled", nil
}

// RedactedRelayURI formats a RelayProfile into a displayable synctool://relay URI with #[REDACTED]
// so AccessKey (#k=) is NEVER exposed to frontend DTOs or logs.
func RedactedRelayURI(prof *envelope.RelayProfile) string {
	if prof == nil {
		return ""
	}
	origin, err := synccrypto.CanonicalRelayOrigin(prof.Endpoint)
	if err != nil {
		origin = strings.TrimSpace(prof.Endpoint)
	}
	pins, _ := envelope.NormalizeSPKIPins(prof.SPKIPins, prof.SPKISHA256, prof.SPKIPin)
	var sb strings.Builder
	sb.WriteString("synctool://relay?v=1&u=")
	sb.WriteString(url.QueryEscape(origin))
	if len(pins) > 0 {
		sb.WriteString("&pin=")
		sb.WriteString(strings.Join(pins, ","))
	}
	sb.WriteString("#[REDACTED]")
	return sb.String()
}

// ShortSPKIPin returns an abbreviated display fingerprint (e.g. "a1b2c3d4...ef012345") for UI display.
func ShortSPKIPin(prof *envelope.RelayProfile) string {
	if prof == nil {
		return ""
	}
	pins, _ := envelope.NormalizeSPKIPins(prof.SPKIPins, prof.SPKISHA256, prof.SPKIPin)
	if len(pins) == 0 {
		return ""
	}
	p := pins[0]
	short := p
	if len(p) >= 16 {
		short = p[:8] + "..." + p[len(p)-8:]
	}
	if len(pins) > 1 {
		return fmt.Sprintf("%s (+%d)", short, len(pins)-1)
	}
	return short
}

func formatUnixRFC3339(ts int64) string {
	if ts <= 0 {
		return ""
	}
	return time.Unix(ts, 0).UTC().Format(time.RFC3339)
}

// BuildRelayStatus constructs a secret-free SyncRelayStatus DTO for the frontend.
func BuildRelayStatus(prof *envelope.RelayProfile, mode string, officialUnlocked bool, certExpiresAt int64, certRotateRecommended bool) models.SyncRelayStatus {
	if prof == nil || mode == "disabled" {
		if mode == "" {
			mode = "disabled"
		}
		return models.SyncRelayStatus{
			Mode:             mode,
			OfficialUnlocked: officialUnlocked,
		}
	}
	if mode == "" {
		mode = "default"
	}
	tlsMode := prof.TLSMode
	if tlsMode == "" {
		if len(prof.SPKIPins) > 0 || prof.SPKISHA256 != "" {
			tlsMode = envelope.TLSModeSPKIPin
		} else {
			tlsMode = envelope.TLSModeSystemCA
		}
	}
	if certExpiresAt > 0 && !certRotateRecommended {
		if remDays := (certExpiresAt - time.Now().Unix()) / 86400; remDays < 30 {
			certRotateRecommended = true
		}
	}
	return models.SyncRelayStatus{
		Mode:                  mode,
		OfficialUnlocked:      officialUnlocked || mode == "default",
		Endpoint:              prof.Endpoint,
		RedactedURI:           RedactedRelayURI(prof),
		RelayID:               prof.RelayID,
		TLSMode:               tlsMode,
		SPKIPinShort:          ShortSPKIPin(prof),
		CertExpiresAt:         formatUnixRFC3339(certExpiresAt),
		CertRotateRecommended: certRotateRecommended,
	}
}

// FormatSyncError scrubs any #fragment/?k= secrets and translates SyncError codes into clear UI errors.
func formatSyncErrorText(err error) error {
	if err == nil {
		return nil
	}
	se, ok := envelope.AsSyncError(err)
	if !ok {
		return errors.New(envelope.RedactMessage(err.Error()))
	}
	safeMsg := envelope.RedactMessage(se.Message)
	switch se.Code {
	case envelope.ErrCodeURIInvalid:
		return errors.New("同步链接或中继地址格式无效")
	case envelope.ErrCodeTLSPinMismatch:
		return errors.New("中继证书不匹配")
	case envelope.ErrCodeTLSCertInvalid:
		return errors.New("中继证书无效或已过期")
	case envelope.ErrCodeAuthFailed:
		return errors.New("中继密钥验证失败")
	case envelope.ErrCodeRelayUnreachable:
		return errors.New("无法连接到同步中继服务器")
	case envelope.ErrCodeSASMismatch:
		return errors.New("6 位安全核验码不匹配或对方已拒绝核验，房间已销毁")
	case envelope.ErrCodeRoomBurned:
		return errors.New("同步房间已销毁或核验失败，请重新发起")
	case envelope.ErrCodeHandshakeTimeout, envelope.ErrCodePipePeerTimeout:
		return errors.New("等待对端响应超时，请确认双方同时在线后重试")
	case envelope.ErrCodeSpoolDisabled:
		return errors.New("当前中继不支持离线暂存，请改用直传")
	case envelope.ErrCodeOfflineQuotaExceeded, envelope.ErrCodeDownloadLimitExceeded, envelope.ErrCodeChunkTooLarge:
		return errors.New("离线暂存信箱配额已满或数据超限，请清理收件箱或改用实时直传")
	case envelope.ErrCodeDeviceUntrusted, envelope.ErrCodeUnauthorizedToken:
		return errors.New("该设备未配对或已被吊销信任，请重新绑定设备")
	case envelope.ErrCodeMsgReplayDetected, envelope.ErrCodeReplayDetected:
		return errors.New("同步数据包已过期或重复")
	case envelope.ErrCodeRateLimited:
		return errors.New("中继请求过于频繁，请稍后再试")
	case envelope.ErrCodeNotFound:
		return errors.New("同步房间或信箱条目不存在、已过期或已被领取销毁")
	case envelope.ErrCodeCryptoHandshakeFailed:
		return errors.New("连接核验失败，请重新发起")
	case envelope.ErrCodeCryptoDecryptFailed, envelope.ErrCodeCryptoSignatureInvalid,
		envelope.ErrCodeHashMismatch, envelope.ErrCodeStreamTruncated, envelope.ErrCodeManifestInvalid:
		return errors.New("数据校验失败，已拒绝导入")
	case envelope.ErrCodeUnsupportedVersion:
		return errors.New("版本不兼容，请将两端升级至最新版本")
	case envelope.ErrCodeClockSkew:
		return errors.New("本机系统时间偏差过大，请校准时间后重试")
	case envelope.ErrCodeRoomBusy, envelope.ErrCodeConflict, envelope.ErrCodeInvalidState:
		return errors.New("同步房间状态冲突，请重新发起")
	case envelope.ErrCodeInterruptedResumable:
		return errors.New("同步传输中断，请重试")
	case envelope.ErrCodeKeystoreError, envelope.ErrCodeStorageIO:
		return errors.New("本地数据读写失败")
	case envelope.ErrCodeCancelled:
		return errors.New("同步操作已取消")
	case envelope.ErrCodeBadRequest:
		return errors.New("同步请求无效")
	default:
		if strings.HasPrefix(se.Code, "ERR_") || safeMsg == "" {
			return errors.New("同步操作失败")
		}
		return errors.New(safeMsg)
	}
}

const maxAutoClockSkewSec = int64(365 * 86400)

// normalizeSynctoolInput trims outer whitespace and strips embedded ASCII whitespace
// when trimmed input starts with synctool:// (case-insensitive) for wrapped terminal URIs.
func normalizeSynctoolInput(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(strings.ToLower(trimmed), "synctool://") {
		return strings.Map(func(r rune) rune {
			switch r {
			case ' ', '\t', '\r', '\n':
				return -1
			default:
				return r
			}
		}, trimmed)
	}
	return trimmed
}

// buildPinnedControlClient creates a short-lived TLS 1.3 + SPKI-pinned HTTP client for zero-blob ACK burn.
func buildPinnedControlClient(profile *envelope.RelayProfile) (*http.Client, error) {
	if profile == nil {
		return nil, envelope.NewError(envelope.ErrCodeURIInvalid, false, 0, "relay profile is nil", nil)
	}
	origin, err := synccrypto.CanonicalRelayOrigin(profile.Endpoint)
	if err != nil {
		return nil, envelope.NewError(envelope.ErrCodeURIInvalid, false, 0, err.Error(), nil)
	}
	parsedOrigin, _ := url.Parse(origin)
	pins, err := envelope.NormalizeSPKIPins(profile.SPKIPins, profile.SPKISHA256, profile.SPKIPin)
	if err != nil {
		return nil, err
	}
	tlsMode := profile.TLSMode
	if tlsMode == "" && len(pins) > 0 {
		tlsMode = envelope.TLSModeSPKIPin
	}
	tlsCfg := &tls.Config{MinVersion: tls.VersionTLS13}
	switch tlsMode {
	case "", envelope.TLSModeSystemCA:
		if parsedOrigin.Scheme == "https" && synccrypto.IsIPHost(parsedOrigin.Hostname()) {
			return nil, envelope.NewError(envelope.ErrCodeURIInvalid, false, 0, "bare IP relay requires spki_pin mode and 64-hex SPKI pin", nil)
		}
	case envelope.TLSModeSPKIPin:
		if len(pins) == 0 || len(pins) > envelope.MaxSPKIPins {
			return nil, envelope.NewError(envelope.ErrCodeURIInvalid, false, 0, "spki_pin mode requires 1..8 valid 64-hex SPKI pins", nil)
		}
		expectedPins := append([]string(nil), pins...)
		tlsCfg.InsecureSkipVerify = true
		tlsCfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return envelope.NewError(envelope.ErrCodeTLSCertInvalid, false, 0, "no TLS certificate", nil)
			}
			leaf := cs.PeerCertificates[0]
			now := time.Now()
			if now.Before(leaf.NotBefore) || now.After(leaf.NotAfter) {
				return envelope.NewError(envelope.ErrCodeTLSCertInvalid, false, 0, "TLS certificate expired", nil)
			}
			sum := sha256.Sum256(leaf.RawSubjectPublicKeyInfo)
			gotPin := hex.EncodeToString(sum[:])
			matched := 0
			for _, exp := range expectedPins {
				matched |= subtle.ConstantTimeCompare([]byte(gotPin), []byte(exp))
			}
			if matched != 1 {
				return envelope.NewError(envelope.ErrCodeTLSPinMismatch, false, 0, "SPKI pin mismatch", nil)
			}
			return nil
		}
	default:
		return nil, envelope.NewError(envelope.ErrCodeURIInvalid, false, 0, "unsupported tls_mode", nil)
	}
	return &http.Client{
		Timeout: 15 * time.Second,
		Transport: &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           (&net.Dialer{Timeout: 10 * time.Second}).DialContext,
			ForceAttemptHTTP2:     true,
			TLSClientConfig:       tlsCfg,
			TLSHandshakeTimeout:   10 * time.Second,
			ResponseHeaderTimeout: 15 * time.Second,
			DisableCompression:    true,
		},
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

func decodeAckWireError(statusCode int, hdr http.Header, body []byte) error {
	if statusCode == http.StatusNotFound && len(bytes.TrimSpace(body)) == 0 {
		return envelope.NewError(envelope.ErrCodeAuthFailed, false, statusCode, "relay rejected authentication (silent 404)", nil)
	}
	var raw map[string]any
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(&raw); err == nil {
		if code, ok := raw["error"].(string); ok && code != "" {
			msg, _ := raw["message"].(string)
			retryable, _ := raw["retryable"].(bool)
			details := make(map[string]any)
			for k, v := range raw {
				if k == "error" || k == "message" || k == "retryable" {
					continue
				}
				details[k] = v
			}
			if hdr != nil {
				if ra := hdr.Get("Retry-After"); ra != "" {
					details["retry_after"] = ra
				}
			}
			if len(details) == 0 {
				details = nil
			}
			return envelope.NewError(code, retryable, statusCode, msg, details)
		}
	}
	if statusCode == http.StatusNotFound {
		return envelope.NewError(envelope.ErrCodeAuthFailed, false, statusCode, "relay returned stealth 404", nil)
	}
	return envelope.NewError(envelope.ErrCodeRelayUnreachable, statusCode >= 500, statusCode, "unexpected relay status "+strconv.Itoa(statusCode), nil)
}

func extractSafeServerTS(details map[string]any, key string) (int64, bool) {
	if details == nil {
		return 0, false
	}
	v, ok := details[key]
	if !ok {
		return 0, false
	}
	switch n := v.(type) {
	case json.Number:
		if i, err := strconv.ParseInt(n.String(), 10, 64); err == nil && i > 0 && i <= envelope.MaxSafeIntJS {
			return i, true
		}
		if f, err := strconv.ParseFloat(n.String(), 64); err == nil && !math.IsNaN(f) && !math.IsInf(f, 0) && f >= 1 && f <= float64(envelope.MaxSafeIntJS) {
			return int64(f), true
		}
	case float64:
		if !math.IsNaN(n) && !math.IsInf(n, 0) && n >= 1 && n <= float64(envelope.MaxSafeIntJS) {
			return int64(n), true
		}
	case int64:
		if n > 0 && n <= envelope.MaxSafeIntJS {
			return n, true
		}
	case int:
		v64 := int64(n)
		if v64 > 0 && v64 <= envelope.MaxSafeIntJS {
			return v64, true
		}
	case string:
		if i, err := strconv.ParseInt(strings.TrimSpace(n), 10, 64); err == nil && i > 0 && i <= envelope.MaxSafeIntJS {
			return i, true
		}
	}
	return 0, false
}

func calibrateAckClockOffset(se *envelope.SyncError, hdr http.Header) (int64, bool) {
	var serverTS int64
	var ok bool
	if se != nil {
		serverTS, ok = extractSafeServerTS(se.Details, "server_ts")
		if !ok {
			serverTS, ok = extractSafeServerTS(se.Details, "server_unix")
		}
	}
	if !ok && hdr != nil {
		if srvTS, err := strconv.ParseInt(strings.TrimSpace(hdr.Get(synccrypto.HeaderRelayTS)), 10, 64); err == nil && srvTS > 0 && srvTS <= envelope.MaxSafeIntJS {
			serverTS = srvTS
			ok = true
		}
	}
	if !ok {
		return 0, false
	}
	skew := serverTS - time.Now().Unix()
	if skew < -maxAutoClockSkewSec || skew > maxAutoClockSkewSec {
		return 0, false
	}
	return skew, true
}

// ackSpoolItemDirect sends an Ed25519-signed POST /v1/spool/{item_id}/ack directly without downloading blobs.
func ackSpoolItemDirect(
	ctx context.Context,
	prof *envelope.RelayProfile,
	mailboxID string,
	mailboxAuthSK ed25519.PrivateKey,
	itemID string,
	clockOffsetSec int64,
	onClockOffset func(int64),
) error {
	cleanID := strings.TrimSpace(itemID)
	if cleanID == "" {
		return envelope.NewError(envelope.ErrCodeBadRequest, false, 0, "empty inbox itemId", nil)
	}
	if prof == nil {
		return envelope.NewError(envelope.ErrCodeURIInvalid, false, 0, "relay profile is nil", nil)
	}
	origin, err := synccrypto.CanonicalRelayOrigin(prof.Endpoint)
	if err != nil {
		return envelope.NewError(envelope.ErrCodeURIInvalid, false, 0, err.Error(), nil)
	}
	httpCli, err := buildPinnedControlClient(prof)
	if err != nil {
		return err
	}
	defer httpCli.CloseIdleConnections()

	path := "/v1/spool/" + url.PathEscape(cleanID) + "/ack"
	bodyBytes := []byte("{}")
	bodyBind := synccrypto.BodyBindingControl(bodyBytes)

	offset := clockOffsetSec
	for attempt := 0; attempt < 2; attempt++ {
		ts := strconv.FormatInt(time.Now().Unix()+offset, 10)
		nonce, err := synccrypto.GenerateNonceHex()
		if err != nil {
			return err
		}
		sig := synccrypto.SignRelayRequest(prof.AccessKey, http.MethodPost, path, ts, nonce, bodyBind, "")
		mbSig := synccrypto.SignMailboxRequest(mailboxAuthSK, http.MethodPost, path, mailboxID, ts, nonce, bodyBind)

		req, err := http.NewRequestWithContext(ctx, http.MethodPost, origin+path, bytes.NewReader(bodyBytes))
		if err != nil {
			return err
		}
		req.ContentLength = int64(len(bodyBytes))
		req.Header.Set("Content-Type", "application/json; charset=utf-8")
		req.Header.Set(synccrypto.HeaderClientAgent, "synctool-go/1.0")
		req.Header.Set(synccrypto.HeaderRelayTS, ts)
		req.Header.Set(synccrypto.HeaderRelayNonce, nonce)
		req.Header.Set(synccrypto.HeaderRelaySig, sig)
		req.Header.Set(synccrypto.HeaderMailboxSig, mbSig)

		resp, err := httpCli.Do(req)
		if err != nil {
			if se, ok := envelope.AsSyncError(err); ok {
				return se
			}
			if ctx != nil && ctx.Err() == context.Canceled || errors.Is(err, context.Canceled) {
				return envelope.WrapError(envelope.ErrCodeCancelled, false, 0, "ack cancelled", err)
			}
			if strings.Contains(err.Error(), "x509:") || strings.Contains(err.Error(), "tls:") {
				return envelope.WrapError(envelope.ErrCodeTLSCertInvalid, false, 0, "tls certificate verification failed", err)
			}
			return envelope.WrapError(envelope.ErrCodeRelayUnreachable, true, 0, "ack inbox item", err)
		}
		respBody, readErr := io.ReadAll(io.LimitReader(resp.Body, 64*1024+1))
		_ = resp.Body.Close()
		if readErr != nil {
			return envelope.WrapError(envelope.ErrCodeRelayUnreachable, true, 0, "ack inbox item", readErr)
		}
		if len(respBody) > 64*1024 {
			respBody = respBody[:64*1024]
		}

		if resp.StatusCode >= 200 && resp.StatusCode < 300 {
			return nil
		}
		if resp.StatusCode >= 300 && resp.StatusCode < 400 {
			return envelope.NewError(envelope.ErrCodeRelayUnreachable, false, resp.StatusCode, "relay HTTP redirect blocked for credential and SPKI pin safety", nil)
		}
		werr := decodeAckWireError(resp.StatusCode, resp.Header, respBody)
		if envelope.IsCode(werr, envelope.ErrCodeNotFound) {
			// Relay explicitly confirmed ERR_NOT_FOUND (already burned/expired).
			return nil
		}
		if se, ok := envelope.AsSyncError(werr); ok && se.Code == envelope.ErrCodeClockSkew && attempt == 0 {
			if skew, ok := calibrateAckClockOffset(se, resp.Header); ok {
				offset = skew
				if onClockOffset != nil {
					onClockOffset(skew)
				}
				continue
			}
		}
		return werr
	}
	return envelope.NewError(envelope.ErrCodeClockSkew, false, 409, "clock skew persisted after calibration retry", nil)
}
