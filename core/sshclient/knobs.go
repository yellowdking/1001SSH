package sshclient

import (
	"sync"
	"time"
)

var (
	knobsMu                  sync.RWMutex
	keepAliveProbeTimeout    = 10 * time.Second
	tunnelKeepAliveInterval  = 30 * time.Second
	wakeProbeTimeout         = 2500 * time.Millisecond
	pumpBatchWindow          = 6 * time.Millisecond
	sftpInitTimeout          = 15 * time.Second
	rttProbeTimeout          = 5 * time.Second
	metricsExecTimeout       = 10 * time.Second
	packedDownloadTimeout    = 30 * time.Minute
	keyDeployDialTimeout     = 20 * time.Second
	keyDeployExecTimeout     = 15 * time.Second
	keyDeployProbeTimeout    = 15 * time.Second
	keyDeployProbeCmdTimeout = 10 * time.Second
	keyDeployHardenTimeout   = 45 * time.Second
	keyDeployVerifyTimeout   = 15 * time.Second
	keyDeployRetryBackoff    = 500 * time.Millisecond
	keyDeployRollbackTimeout = 25 * time.Second

	knownHostsPathFuncMu sync.RWMutex
	knownHostsPathFunc   = DefaultKnownHostsPath
)

func getKeepAliveProbeTimeout() time.Duration {
	knobsMu.RLock()
	d := keepAliveProbeTimeout
	knobsMu.RUnlock()
	return d
}

func setKeepAliveProbeTimeout(d time.Duration) time.Duration {
	knobsMu.Lock()
	prev := keepAliveProbeTimeout
	keepAliveProbeTimeout = d
	knobsMu.Unlock()
	return prev
}

func getTunnelKeepAliveInterval() time.Duration {
	knobsMu.RLock()
	d := tunnelKeepAliveInterval
	knobsMu.RUnlock()
	return d
}

func setTunnelKeepAliveInterval(d time.Duration) time.Duration {
	knobsMu.Lock()
	prev := tunnelKeepAliveInterval
	tunnelKeepAliveInterval = d
	knobsMu.Unlock()
	return prev
}

func getWakeProbeTimeout() time.Duration {
	knobsMu.RLock()
	d := wakeProbeTimeout
	knobsMu.RUnlock()
	return d
}

func setWakeProbeTimeout(d time.Duration) time.Duration {
	knobsMu.Lock()
	prev := wakeProbeTimeout
	wakeProbeTimeout = d
	knobsMu.Unlock()
	return prev
}

func getPumpBatchWindow() time.Duration {
	knobsMu.RLock()
	d := pumpBatchWindow
	knobsMu.RUnlock()
	return d
}

func setPumpBatchWindow(d time.Duration) time.Duration {
	knobsMu.Lock()
	prev := pumpBatchWindow
	pumpBatchWindow = d
	knobsMu.Unlock()
	return prev
}

func getSFTPInitTimeout() time.Duration {
	knobsMu.RLock()
	d := sftpInitTimeout
	knobsMu.RUnlock()
	return d
}

func setSFTPInitTimeout(d time.Duration) time.Duration {
	knobsMu.Lock()
	prev := sftpInitTimeout
	sftpInitTimeout = d
	knobsMu.Unlock()
	return prev
}

func getRTTProbeTimeout() time.Duration {
	knobsMu.RLock()
	d := rttProbeTimeout
	knobsMu.RUnlock()
	return d
}

func setRTTProbeTimeout(d time.Duration) time.Duration {
	knobsMu.Lock()
	prev := rttProbeTimeout
	rttProbeTimeout = d
	knobsMu.Unlock()
	return prev
}

func getMetricsExecTimeout() time.Duration {
	knobsMu.RLock()
	d := metricsExecTimeout
	knobsMu.RUnlock()
	return d
}

func setMetricsExecTimeout(d time.Duration) time.Duration {
	knobsMu.Lock()
	prev := metricsExecTimeout
	metricsExecTimeout = d
	knobsMu.Unlock()
	return prev
}

func getPackedDownloadTimeout() time.Duration {
	knobsMu.RLock()
	d := packedDownloadTimeout
	knobsMu.RUnlock()
	return d
}

func setPackedDownloadTimeout(d time.Duration) time.Duration {
	knobsMu.Lock()
	prev := packedDownloadTimeout
	packedDownloadTimeout = d
	knobsMu.Unlock()
	return prev
}

func getKeyDeployDialTimeout() time.Duration {
	knobsMu.RLock()
	d := keyDeployDialTimeout
	knobsMu.RUnlock()
	return d
}

func getKeyDeployExecTimeout() time.Duration {
	knobsMu.RLock()
	d := keyDeployExecTimeout
	knobsMu.RUnlock()
	return d
}

func setKeyDeployExecTimeout(d time.Duration) time.Duration {
	knobsMu.Lock()
	prev := keyDeployExecTimeout
	keyDeployExecTimeout = d
	knobsMu.Unlock()
	return prev
}

func getKeyDeployProbeTimeout() time.Duration {
	knobsMu.RLock()
	d := keyDeployProbeTimeout
	knobsMu.RUnlock()
	return d
}

func getKeyDeployProbeCmdTimeout() time.Duration {
	knobsMu.RLock()
	d := keyDeployProbeCmdTimeout
	knobsMu.RUnlock()
	return d
}

func getKeyDeployHardenTimeout() time.Duration {
	knobsMu.RLock()
	d := keyDeployHardenTimeout
	knobsMu.RUnlock()
	return d
}

func getKeyDeployVerifyTimeout() time.Duration {
	knobsMu.RLock()
	d := keyDeployVerifyTimeout
	knobsMu.RUnlock()
	return d
}

func setKeyDeployVerifyTimeout(d time.Duration) time.Duration {
	knobsMu.Lock()
	prev := keyDeployVerifyTimeout
	keyDeployVerifyTimeout = d
	knobsMu.Unlock()
	return prev
}

func getKeyDeployRetryBackoff() time.Duration {
	knobsMu.RLock()
	d := keyDeployRetryBackoff
	knobsMu.RUnlock()
	return d
}

func setKeyDeployRetryBackoff(d time.Duration) time.Duration {
	knobsMu.Lock()
	prev := keyDeployRetryBackoff
	keyDeployRetryBackoff = d
	knobsMu.Unlock()
	return prev
}

func getKeyDeployRollbackTimeout() time.Duration {
	knobsMu.RLock()
	d := keyDeployRollbackTimeout
	knobsMu.RUnlock()
	return d
}

func getKnownHostsPathFunc() func() string {
	knownHostsPathFuncMu.RLock()
	fn := knownHostsPathFunc
	knownHostsPathFuncMu.RUnlock()
	return fn
}

func setKnownHostsPathFunc(fn func() string) func() string {
	knownHostsPathFuncMu.Lock()
	prev := knownHostsPathFunc
	knownHostsPathFunc = fn
	knownHostsPathFuncMu.Unlock()
	return prev
}
