package syncsvc

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestLiveRelayE2EOneshotQRAndSASAndPairedSpoolWatchAckRevokeIOS(t *testing.T) {
	relayURI := startLiveRelayIOS(t, "disk")
	t.Setenv("SYNCTOOL_DEFAULT_RELAY_URI", relayURI)

	alice := newTestPeerIOS(t, "Alice-PC")
	bob := newTestPeerIOS(t, "Bob-Laptop")
	if _, err := alice.mgr.UnlockOfficialRelay(alice.store, "1001xxbox"); err != nil {
		t.Fatalf("unlock Alice official relay: %v", err)
	}
	if _, err := bob.mgr.UnlockOfficialRelay(bob.store, "1001xxbox"); err != nil {
		t.Fatalf("unlock Bob official relay: %v", err)
	}
	keyMeta := seedVaultSampleIOS(t, alice.store)

	// Ping check & secret redaction verification
	pingInfo, err := alice.mgr.TestRelay(context.Background(), alice.store, "")
	if err != nil || pingInfo.SpoolMode != "disk" || pingInfo.CertExpiresAt == "" {
		t.Fatalf("TestRelay failed: %+v err=%v", pingInfo, err)
	}
	ovA, err := alice.mgr.GetOverview(alice.store)
	if err != nil {
		t.Fatalf("GetOverview failed: %v", err)
	}
	ovBytes, _ := json.Marshal(ovA)
	if strings.Contains(string(ovBytes), "#k=") || !strings.Contains(ovA.Relay.RedactedURI, "#[REDACTED]") {
		t.Fatalf("GetOverview leaked #k= or missed #[REDACTED]: %s", string(ovBytes))
	}

	// 1. Mode 1 One-Shot QR (m=1)
	ctx := context.Background()
	send1, err := alice.mgr.StartOneShotSend(ctx, alice.store, 1, false)
	if err != nil || send1.PairURI == "" || send1.ServerCount != 1 || send1.KeyCount != 1 {
		t.Fatalf("StartOneShotSend m=1 failed: %+v err=%v", send1, err)
	}
	recv1, err := bob.mgr.StartReceive(ctx, bob.store, send1.PairURI)
	if err != nil {
		t.Fatalf("StartReceive m=1 failed: %v", err)
	}
	recv1Final := waitFlowStateIOS(t, bob.mgr, recv1.SessionID, "ready_preview")
	waitFlowStateIOS(t, alice.mgr, send1.SessionID, "completed")
	if recv1Final.Preview == nil || recv1Final.Preview.ServerCount != 1 {
		t.Fatalf("expected preview with 1 server, got %+v", recv1Final.Preview)
	}

	// 2. Mode 2 One-Shot SAS (m=2) with 1 wrong initiator attempt + mandatory Responder ConfirmSAS
	send2, err := alice.mgr.StartOneShotSend(ctx, alice.store, 2, false)
	if err != nil || send2.RoomCode == "" {
		t.Fatalf("StartOneShotSend m=2 failed: %+v err=%v", send2, err)
	}
	recv2, err := bob.mgr.StartReceive(ctx, bob.store, send2.RoomCode)
	if err != nil {
		t.Fatalf("StartReceive m=2 failed: %v", err)
	}
	bobSASState := waitFlowStateIOS(t, bob.mgr, recv2.SessionID, "awaiting_sas_confirm")
	aliceSASState := waitFlowStateIOS(t, alice.mgr, send2.SessionID, "awaiting_sas_input")
	if len(bobSASState.SAS) != 6 || aliceSASState.SASAttemptsRemaining != 3 {
		t.Fatalf("unexpected SAS states: bob=%+v alice=%+v", bobSASState, aliceSASState)
	}
	// Approve on Responder
	if err := bob.mgr.ConfirmSAS(recv2.SessionID, true); err != nil {
		t.Fatalf("ConfirmSAS(true) failed: %v", err)
	}
	// Submit 1 wrong SAS on Initiator -> must decrement attempts to 2 without burning room yet!
	wrongSAS := "000000"
	if bobSASState.SAS == wrongSAS {
		wrongSAS = "999999"
	}
	if err := alice.mgr.SubmitSASInput(send2.SessionID, wrongSAS); err != nil {
		t.Fatalf("SubmitSASInput wrong failed: %v", err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		st, _ := alice.mgr.GetFlowStatus(send2.SessionID)
		if st.State == "awaiting_sas_input" && st.SASAttemptsRemaining == 2 {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}
	// Now submit matching 6-digit SAS -> transfer completes!
	if err := alice.mgr.SubmitSASInput(send2.SessionID, bobSASState.SAS); err != nil {
		t.Fatalf("SubmitSASInput correct failed: %v", err)
	}
	waitFlowStateIOS(t, bob.mgr, recv2.SessionID, "ready_preview")
	waitFlowStateIOS(t, alice.mgr, send2.SessionID, "completed")

	// 3. Bidirectional Device Bind (custom relay 1-scan import via includeRelay=true!) + 0-RTT Spool + Watch + ACK + Dismiss + Revoke
	charlie := newTestPeerIOS(t, "Charlie-Phone")
	// Configure Alice with explicit custom relay, leave Charlie on broken default env to prove 1-scan import!
	if _, err := alice.mgr.SetCustomRelay(alice.store, relayURI); err != nil {
		t.Fatalf("SetCustomRelay on Alice failed: %v", err)
	}
	t.Setenv("SYNCTOOL_DEFAULT_RELAY_URI", "")

	bindOffer, err := alice.mgr.StartDeviceBind(ctx, alice.store, 1, true)
	if err != nil {
		t.Fatalf("StartDeviceBind failed: %v", err)
	}
	bindAccept, err := charlie.mgr.AcceptDeviceBind(ctx, charlie.store, bindOffer.PairURI)
	if err != nil {
		t.Fatalf("AcceptDeviceBind failed: %v", err)
	}
	waitFlowStateIOS(t, alice.mgr, bindOffer.SessionID, "completed")
	charlieDone := waitFlowStateIOS(t, charlie.mgr, bindAccept.SessionID, "completed")
	if charlieDone.PairedDevice == nil || charlieDone.PairedDevice.Label != "Alice-PC" {
		t.Fatalf("unexpected paired device on Charlie: %+v", charlieDone.PairedDevice)
	}
	ovCharlie, err := charlie.mgr.GetOverview(charlie.store)
	if err != nil || ovCharlie.Relay.Mode != "custom" || len(ovCharlie.PairedDevices) != 1 {
		t.Fatalf("expected Charlie to auto-import custom relay and 1 paired device: %+v err=%v", ovCharlie, err)
	}

	// Start WatchInbox on Charlie before Alice pushes 0-RTT spool parcel!
	if err := charlie.mgr.StartWatchInbox(ctx, charlie.store); err != nil {
		t.Fatalf("StartWatchInbox failed: %v", err)
	}
	pushRes, err := alice.mgr.SendToDevice(ctx, alice.store, ovCharlie.LocalDeviceID, "auto")
	if err != nil || pushRes.Status != "sent_spool" || pushRes.MsgID == "" {
		t.Fatalf("SendToDevice spool failed: %+v err=%v", pushRes, err)
	}

	// Verify WatchInbox emitted "sync:inbox_updated".
	watchDeadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(watchDeadline) {
		charlie.mu.Lock()
		hits := charlie.inboxHits
		charlie.mu.Unlock()
		if hits > 0 {
			break
		}
		time.Sleep(25 * time.Millisecond)
	}
	charlie.mu.Lock()
	gotInboxWatch := charlie.inboxHits
	charlie.mu.Unlock()
	if gotInboxWatch == 0 {
		t.Fatal("expected WatchInbox to emit sync:inbox_updated event")
	}

	// Phase-1 ListInbox returns counts without downloading blob; ApplyInboxItem imports & burns!
	items, err := charlie.mgr.ListInbox(ctx, charlie.store)
	if err != nil || len(items) != 1 || items[0].ServerCount != 1 || items[0].KeyCount != 1 || items[0].SenderLabel != "Alice-PC" {
		t.Fatalf("unexpected ListInbox items: %+v err=%v", items, err)
	}
	impSum, err := charlie.mgr.ApplyInboxItem(ctx, charlie.store, items[0].ItemID, "merge")
	if err != nil || impSum.ServersAdded != 1 || impSum.KeysAdded != 1 {
		t.Fatalf("ApplyInboxItem failed: %+v err=%v", impSum, err)
	}
	if len(charlie.store.ListServers()) != 1 || charlie.store.ListSSHKeys()[0].Fingerprint != keyMeta.Fingerprint {
		t.Fatal("imported Charlie vault contents mismatch")
	}
	afterApply, err := charlie.mgr.ListInbox(ctx, charlie.store)
	if err != nil || len(afterApply) != 0 {
		t.Fatalf("expected empty inbox after ACK burn, got %+v err=%v", afterApply, err)
	}

	// Push a second item and DismissInboxItem (zero-blob direct /ack burn)!
	if _, err := alice.mgr.SendToDevice(ctx, alice.store, ovCharlie.LocalDeviceID, "spool"); err != nil {
		t.Fatalf("second SendToDevice failed: %v", err)
	}
	items2, err := charlie.mgr.ListInbox(ctx, charlie.store)
	if err != nil || len(items2) != 1 {
		t.Fatalf("expected 1 item before dismiss, got %+v err=%v", items2, err)
	}
	if err := charlie.mgr.DismissInboxItem(ctx, charlie.store, items2[0].ItemID); err != nil {
		t.Fatalf("DismissInboxItem failed: %v", err)
	}
	if rem, err := charlie.mgr.ListInbox(ctx, charlie.store); err != nil || len(rem) != 0 {
		t.Fatalf("expected 0 items after DismissInboxItem, got %+v err=%v", rem, err)
	}

	// Revoke Alice on Charlie -> Alice's next spool push must be rejected by relay!
	ovAlice, _ := alice.mgr.GetOverview(alice.store)
	if err := charlie.mgr.RevokeDevice(ctx, charlie.store, ovAlice.LocalDeviceID); err != nil {
		t.Fatalf("RevokeDevice failed: %v", err)
	}
	if _, err := alice.mgr.SendToDevice(ctx, alice.store, ovCharlie.LocalDeviceID, "spool"); err == nil {
		t.Fatal("expected spool push using revoked deposit_token to be rejected")
	}
}

func TestLiveRelaySpoolOffSuggestPipeAndDirectPipeTransferIOS(t *testing.T) {
	noSpoolURI := startLiveRelayIOS(t, "off")
	t.Setenv("SYNCTOOL_DEFAULT_RELAY_URI", noSpoolURI)

	alice := newTestPeerIOS(t, "Alice-NoSpool")
	bob := newTestPeerIOS(t, "Bob-NoSpool")
	if _, err := alice.mgr.UnlockOfficialRelay(alice.store, "1001xxbox"); err != nil {
		t.Fatalf("unlock Alice official relay: %v", err)
	}
	if _, err := bob.mgr.UnlockOfficialRelay(bob.store, "1001xxbox"); err != nil {
		t.Fatalf("unlock Bob official relay: %v", err)
	}
	seedVaultSampleIOS(t, alice.store)
	ctx := context.Background()

	// Pair over --spool=off relay
	bOffer, err := alice.mgr.StartDeviceBind(ctx, alice.store, 1, false)
	if err != nil {
		t.Fatalf("StartDeviceBind on --spool=off failed: %v", err)
	}
	bAcc, err := bob.mgr.AcceptDeviceBind(ctx, bob.store, bOffer.PairURI)
	if err != nil {
		t.Fatalf("AcceptDeviceBind on --spool=off failed: %v", err)
	}
	waitFlowStateIOS(t, alice.mgr, bOffer.SessionID, "completed")
	waitFlowStateIOS(t, bob.mgr, bAcc.SessionID, "completed")

	ovBob, _ := bob.mgr.GetOverview(bob.store)
	// "auto" on --spool=off must cleanly return status="suggest_pipe" instead of error!
	autoRes, err := alice.mgr.SendToDevice(ctx, alice.store, ovBob.LocalDeviceID, "auto")
	if err != nil || autoRes.Status != "suggest_pipe" {
		t.Fatalf("expected status='suggest_pipe' on --spool=off relay, got %+v err=%v", autoRes, err)
	}

	// Switching to "pipe" streams 0-RTT direct room transfer end-to-end!
	pipeRes, err := alice.mgr.SendToDevice(ctx, alice.store, ovBob.LocalDeviceID, "pipe")
	if err != nil || pipeRes.Status != "pipe_offer_ready" || pipeRes.PairURI == "" {
		t.Fatalf("SendToDevice('pipe') failed: %+v err=%v", pipeRes, err)
	}
	recvDirect, err := bob.mgr.StartReceive(ctx, bob.store, pipeRes.PairURI)
	if err != nil {
		t.Fatalf("StartReceive direct failed: %v", err)
	}
	directPreview := waitFlowStateIOS(t, bob.mgr, recvDirect.SessionID, "ready_preview")
	waitFlowStateIOS(t, alice.mgr, pipeRes.SessionID, "completed")
	if directPreview.Preview == nil || directPreview.Preview.ServerCount != 1 {
		t.Fatalf("unexpected direct preview: %+v", directPreview.Preview)
	}
}
