package sshclient

import "encoding/base64"

// TerminalDataSink lets an EventSink receive raw terminal bytes without base64/JSON overhead.
type TerminalDataSink interface {
	EmitTerminalData(sessionID string, chunk []byte)
}

func (m *Manager) emitTerminalData(sessionID string, chunk []byte) {
	if len(chunk) == 0 || m.events == nil {
		return
	}
	if tds, ok := m.events.(TerminalDataSink); ok {
		tds.EmitTerminalData(sessionID, chunk)
		return
	}
	m.events.Emit("terminal:data", map[string]string{
		"sessionId": sessionID,
		"data":      base64.StdEncoding.EncodeToString(chunk),
	})
}
