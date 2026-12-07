package engine

import (
	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/schema"
)

func (e *Engine) dispatchDiagRPC(method, payloadJSON string) (any, bool, error) {
	switch method {
	case "getDiagnostics":
		var req struct {
			Limit int `json:"limit"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		if req.Limit <= 0 {
			req.Limit = 100
		}
		s := diag.DefaultRecorder().Snapshot(req.Limit)
		out := models.DiagnosticSummary{TotalRecorded: s.TotalRecorded, ErrorCount: s.ErrorCount, Entries: make([]models.DiagnosticEntry, 0, len(s.Entries))}
		for _, en := range s.Entries {
			out.Entries = append(out.Entries, models.DiagnosticEntry(en))
		}
		return out, true, nil

	case "exportDiagnostics":
		var req struct {
			Limit int `json:"limit"`
		}
		if err := decodePayload(payloadJSON, &req); err != nil {
			return nil, true, err
		}
		if req.Limit <= 0 {
			req.Limit = 200
		}
		return diag.DefaultRecorder().ExportText(req.Limit), true, nil

	case "clearDiagnostics":
		diag.DefaultRecorder().Clear()
		return true, true, nil

	case "getSchemas":
		return schema.ListSchemas(), true, nil

	default:
		return nil, false, nil
	}
}
