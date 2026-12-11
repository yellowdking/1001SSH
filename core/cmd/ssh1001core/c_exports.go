//go:build cgo

package main

/*
#include <stdlib.h>
*/
import "C"

import (
	"unsafe"

	"github.com/yellowdking/1001SSH/core/engine"
)

var globalEngine = engine.NewEngine()

//export Ssh1001CoreInit
func Ssh1001CoreInit(dataDir, tempDir, deviceName, appVersion, deviceKeyHex *C.char) *C.char {
	res := globalEngine.InitSimple(
		cStr(dataDir),
		cStr(tempDir),
		cStr(deviceName),
		cStr(appVersion),
		cStr(deviceKeyHex),
		"yellowdking/1001SSH-iOS",
	)
	return C.CString(res)
}

//export Ssh1001CoreCallJSON
func Ssh1001CoreCallJSON(method, payloadJSON *C.char) *C.char {
	res := globalEngine.CallJSON(cStr(method), cStr(payloadJSON))
	return C.CString(res)
}

//export Ssh1001CoreWriteInput
func Ssh1001CoreWriteInput(sessionID, data *C.char, length C.int) C.int {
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

//export Ssh1001CoreWaitEvents
func Ssh1001CoreWaitEvents(timeoutMs, maxBatch C.int) *C.char {
	res := globalEngine.WaitEvents(int(timeoutMs), int(maxBatch))
	return C.CString(res)
}

//export Ssh1001CoreSetSuspended
func Ssh1001CoreSetSuspended(suspended C.int) {
	globalEngine.SetSuspended(suspended != 0)
}

//export Ssh1001CoreFree
func Ssh1001CoreFree(ptr *C.char) {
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
