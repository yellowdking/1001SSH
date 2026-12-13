package engine

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"github.com/yellowdking/1001SSH/core/models"
)

func TestDockerUpdateSummaryEventAndRPCLockedState(t *testing.T) {
	dataDir := filepath.Join(testTempDir(t), "AppSupport")
	tempDir := filepath.Join(testTempDir(t), "tmp")
	eng := NewEngine()
	t.Cleanup(eng.teardownExisting)
	keyHex := newTestDeviceKeyHex(t)
	if raw := eng.InitSimple(dataDir, tempDir, "Mac", "", keyHex, ""); !strings.Contains(raw, `"ok":true`) {
		t.Fatalf("Init failed: %s", raw)
	}

	_ = eng.WaitEvents(0, 64)
	eng.events.push("docker:update-summary", models.DockerUpdateSummary{
		SessionID:       "sess-docker-1",
		ServerID:        "srv-docker-1",
		DockerAvailable: true,
		TotalChecked:    2,
		UpdatableCount:  1,
		CheckedAt:       "2026-12-12T00:00:00Z",
		Items: []models.DockerContainerUpdateStatus{
			{
				ContainerID:   "c1",
				ContainerName: "npm",
				Image:         "jc21/nginx-proxy-manager:latest",
				LocalCreated:  "2026-10-15T10:00:00Z",
				RemoteCreated: "2026-12-10T10:00:00Z",
				HasUpdate:     true,
			},
		},
	})

	evRaw := eng.WaitEvents(50, 8)
	var batch []CoreEventEnvelope
	if err := json.Unmarshal([]byte(evRaw), &batch); err != nil {
		t.Fatalf("unmarshal events failed: %v (%s)", err, evRaw)
	}
	if len(batch) != 1 || batch[0].Type != "docker:update-summary" || batch[0].DockerUpdate == nil {
		t.Fatalf("expected docker:update-summary envelope, got %s", evRaw)
	}
	du := batch[0].DockerUpdate
	if du.SessionID != "sess-docker-1" || du.UpdatableCount != 1 || len(du.Items) != 1 || du.Items[0].ContainerName != "npm" {
		t.Fatalf("unexpected docker update payload: %+v", du)
	}

	_ = callRPC[bool](t, eng, "lockVault", `{}`)
	for _, method := range []string{"checkDockerUpdates", "dockerDirectPullImage"} {
		resp := eng.CallJSON(method, `{"sessionId":"sess-docker-1","image":"alpine:latest"}`)
		if !strings.Contains(resp, `"ok":false`) || !strings.Contains(resp, "保险库已锁定") {
			t.Fatalf("expected locked vault rejection for %s, got %s", method, resp)
		}
	}
}
