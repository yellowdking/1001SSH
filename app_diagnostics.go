package main

import (
	"github.com/yellowdking/GravitySSH/core/diag"
	"github.com/yellowdking/GravitySSH/core/models"
	"github.com/yellowdking/GravitySSH/core/schema"
)

func (a *App) GetDiagnostics(limit int) (models.DiagnosticSummary, error) {
	if _, _, _, err := a.unlockedDeps(); err != nil {
		return models.DiagnosticSummary{}, err
	}
	snap := diag.DefaultRecorder().Snapshot(limit)
	out := models.DiagnosticSummary{
		TotalRecorded: snap.TotalRecorded,
		ErrorCount:    snap.ErrorCount,
		Entries:       make([]models.DiagnosticEntry, 0, len(snap.Entries)),
	}
	for _, e := range snap.Entries {
		out.Entries = append(out.Entries, models.DiagnosticEntry(e))
	}
	return out, nil
}

func (a *App) ExportDiagnostics(limit int) (string, error) {
	if _, _, _, err := a.unlockedDeps(); err != nil {
		return "", err
	}
	return diag.DefaultRecorder().ExportText(limit), nil
}

func (a *App) ClearDiagnostics() error {
	if _, _, _, err := a.unlockedDeps(); err != nil {
		return err
	}
	diag.DefaultRecorder().Clear()
	return nil
}

func (a *App) GetSchemas() ([]schema.EntitySchema, error) {
	return schema.ListSchemas(), nil
}
