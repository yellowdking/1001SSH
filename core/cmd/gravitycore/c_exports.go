//go:build cgo

package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"unsafe"

	"github.com/yellowdking/GravitySSH/core/engine"
)

var globalEngine = engine.NewEngine()

//export GravityCoreInit
func GravityCoreInit(dataDir, tempDir, deviceName, appVersion, deviceKeyHex *C.char) *C.char {
	res := globalEngine.InitSimple(
		cStr(dataDir),
		cStr(tempDir),
		cStr(deviceName),
		cStr(appVersion),
		cStr(deviceKeyHex),
		"yellowdking/GravitySSH-iOS",
	)
	return C.CString(res)
}

//export GravityCoreCallJSON
func GravityCoreCallJSON(method, payloadJSON *C.char) *C.char {
	res := globalEngine.CallJSON(cStr(method), cStr(payloadJSON))
	return C.CString(res)
}

//export GravityCoreWriteInput
func GravityCoreWriteInput(sessionID, data *C.char, length C.int) C.int {
	if sessionID == nil {
		return -1
	}
	var raw []byte
	if data != nil && length > 0 {
		raw = C.GoBytes(unsafe.Pointer(data), length)
		defer clear(raw)
	}
	return C.int(globalEngine.WriteInput(C.GoString(sessionID), raw))
}

//export GravityCoreWaitEvents
func GravityCoreWaitEvents(timeoutMs, maxBatch C.int) *C.char {
	res := globalEngine.WaitEvents(int(timeoutMs), int(maxBatch))
	return C.CString(res)
}

//export GravityCoreSetSuspended
func GravityCoreSetSuspended(suspended C.int) {
	globalEngine.SetSuspended(suspended != 0)
}

//export GravityCoreFree
func GravityCoreFree(ptr *C.char) {
	if ptr != nil {
		C.free(unsafe.Pointer(ptr))
	}
}

func cStr(p *C.char) string {
	if p == nil {
		return ""
	}
	return C.GoString(p)
}
