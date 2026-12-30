//go:build windows

package dragout

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
)

const (
	gaRoot            = 2
	coinitApartment   = 0x2
	rpcEChangedMode   = 0x80010106
	sFalse            = 0x00000001
	vtableQuerySvcIdx = 3
	vtableGetWndIdx   = 3
)

var (
	user32               = syscall.NewLazyDLL("user32.dll")
	kernel32             = syscall.NewLazyDLL("kernel32.dll")
	shell32              = syscall.NewLazyDLL("shell32.dll")
	ole32                = syscall.NewLazyDLL("ole32.dll")
	pGetCursorPos        = user32.NewProc("GetCursorPos")
	pWindowFromPoint     = user32.NewProc("WindowFromPoint")
	pGetAncestor         = user32.NewProc("GetAncestor")
	pGetWindowThreadPID  = user32.NewProc("GetWindowThreadProcessId")
	pGetClassNameW       = user32.NewProc("GetClassNameW")
	pIsWindowVisible     = user32.NewProc("IsWindowVisible")
	pGetCurrentProcessID = kernel32.NewProc("GetCurrentProcessId")
	pSHGetKnownFolder    = shell32.NewProc("SHGetKnownFolderPath")
	pCoTaskMemFree       = ole32.NewProc("CoTaskMemFree")

	folderIDDesktop   = ole.GUID{Data1: 0xB4BFCC3A, Data2: 0xDB2C, Data3: 0x424C, Data4: [8]byte{0xB0, 0x29, 0x7F, 0xE9, 0x9A, 0x87, 0xC6, 0x41}}
	folderIDDownloads = ole.GUID{Data1: 0x374DE290, Data2: 0x123F, Data3: 0x4565, Data4: [8]byte{0x91, 0x64, 0x39, 0xC4, 0x92, 0x5E, 0x46, 0x7B}}

	iidIServiceProvider = &ole.GUID{Data1: 0x6D5140C1, Data2: 0x7436, Data3: 0x11CE, Data4: [8]byte{0x80, 0x34, 0x00, 0xAA, 0x00, 0x60, 0x09, 0xFA}}
	sidSTopLevelBrowser = &ole.GUID{Data1: 0x4C96BE40, Data2: 0x915C, Data3: 0x11CF, Data4: [8]byte{0x99, 0xD3, 0x00, 0xAA, 0x00, 0x4A, 0xE8, 0x37}}
	iidIShellBrowser    = &ole.GUID{Data1: 0x000214E2, Data2: 0x0000, Data3: 0x0000, Data4: [8]byte{0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46}}
)

type winPoint struct {
	X int32
	Y int32
}

// ResolveDropTargetDir inspects the window under the current OS cursor.
// It returns droppedInsideApp=true when the cursor is over this application's own window.
func ResolveDropTargetDir() (string, bool, error) {
	var pt winPoint
	if r, _, _ := pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt))); r == 0 {
		return fallbackDownloadsDir(), false, nil
	}
	packedPt := uintptr(uint32(pt.X)) | (uintptr(uint32(pt.Y)) << 32)
	hwnd, _, _ := pWindowFromPoint.Call(packedPt)
	if hwnd == 0 {
		return fallbackDownloadsDir(), false, nil
	}
	rootHwnd, _, _ := pGetAncestor.Call(hwnd, gaRoot)
	if rootHwnd == 0 {
		rootHwnd = hwnd
	}

	var pid uint32
	pGetWindowThreadPID.Call(rootHwnd, uintptr(unsafe.Pointer(&pid)))
	curPID, _, _ := pGetCurrentProcessID.Call()
	if pid != 0 && uintptr(pid) == curPID {
		return "", true, nil
	}

	cls := windowClassName(hwnd)
	rootCls := windowClassName(rootHwnd)
	if isDesktopClass(cls) || isDesktopClass(rootCls) {
		return fallbackDesktopDir(), false, nil
	}
	if rootCls == "CabinetWClass" || rootCls == "ExploreWClass" {
		if dir := resolveExplorerWindowPath(rootHwnd); dir != "" {
			return dir, false, nil
		}
	}
	return fallbackDownloadsDir(), false, nil
}

func isDesktopClass(cls string) bool {
	switch cls {
	case "Progman", "WorkerW", "SysListView32", "SHELLDLL_DefView":
		return true
	default:
		return false
	}
}

func windowClassName(hwnd uintptr) string {
	var buf [128]uint16
	n, _, _ := pGetClassNameW.Call(hwnd, uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
	if n == 0 {
		return ""
	}
	return syscall.UTF16ToString(buf[:n])
}

func knownFolderPath(folderID ole.GUID) string {
	var rawPtr *uint16
	hr, _, _ := pSHGetKnownFolder.Call(
		uintptr(unsafe.Pointer(&folderID)),
		0,
		0,
		uintptr(unsafe.Pointer(&rawPtr)),
	)
	if hr != 0 || rawPtr == nil {
		return ""
	}
	defer pCoTaskMemFree.Call(uintptr(unsafe.Pointer(rawPtr)))
	return windowsPtrToString(rawPtr)
}

func windowsPtrToString(p *uint16) string {
	if p == nil {
		return ""
	}
	end := unsafe.Pointer(p)
	n := 0
	for n < 32768 && *(*uint16)(end) != 0 {
		end = unsafe.Add(end, 2)
		n++
	}
	return syscall.UTF16ToString(unsafe.Slice(p, n))
}

func fallbackDesktopDir() string {
	if d := knownFolderPath(folderIDDesktop); isDir(d) {
		return d
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "Desktop")
	}
	return "."
}

func fallbackDownloadsDir() string {
	if d := knownFolderPath(folderIDDownloads); isDir(d) {
		return d
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, "Downloads")
	}
	return "."
}

func isDir(p string) bool {
	if p == "" {
		return false
	}
	st, err := os.Stat(p)
	return err == nil && st.IsDir()
}

type explorerCandidate struct {
	path    string
	visible bool
}

func resolveExplorerWindowPath(targetHWND uintptr) string {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	shouldUninit := false
	if err := ole.CoInitializeEx(0, coinitApartment); err == nil {
		shouldUninit = true
	} else if oleErr, ok := err.(*ole.OleError); ok {
		code := oleErr.Code()
		if code == sFalse {
			shouldUninit = true
		} else if code != rpcEChangedMode {
			return ""
		}
	}
	if shouldUninit {
		defer ole.CoUninitialize()
	}

	unknown, err := oleutil.CreateObject("Shell.Application")
	if err != nil || unknown == nil {
		return ""
	}
	defer unknown.Release()

	shellDisp, err := unknown.QueryInterface(ole.IID_IDispatch)
	if err != nil || shellDisp == nil {
		return ""
	}
	defer shellDisp.Release()

	winsVar, err := oleutil.CallMethod(shellDisp, "Windows")
	if err != nil {
		return ""
	}
	defer winsVar.Clear()
	winsDisp := winsVar.ToIDispatch()
	if winsDisp == nil {
		return ""
	}

	countVar, err := oleutil.GetProperty(winsDisp, "Count")
	if err != nil {
		return ""
	}
	count := int(countVar.Val)
	countVar.Clear()

	var candidates []explorerCandidate
	for i := 0; i < count; i++ {
		if cand, ok := inspectExplorerWindow(winsDisp, i, targetHWND); ok {
			candidates = append(candidates, cand)
		}
	}
	if len(candidates) == 0 {
		return ""
	}
	for _, c := range candidates {
		if c.visible {
			return c.path
		}
	}
	return candidates[0].path
}

func inspectExplorerWindow(winsDisp *ole.IDispatch, index int, targetHWND uintptr) (explorerCandidate, bool) {
	itemVar, err := oleutil.CallMethod(winsDisp, "Item", index)
	if err != nil {
		return explorerCandidate{}, false
	}
	defer itemVar.Clear()
	itemDisp := itemVar.ToIDispatch()
	if itemDisp == nil {
		return explorerCandidate{}, false
	}

	hwndVar, err := oleutil.GetProperty(itemDisp, "HWND")
	if err != nil {
		return explorerCandidate{}, false
	}
	winHWND := uintptr(hwndVar.Val)
	hwndVar.Clear()
	if winHWND != targetHWND {
		return explorerCandidate{}, false
	}

	docVar, err := oleutil.GetProperty(itemDisp, "Document")
	if err != nil {
		return explorerCandidate{}, false
	}
	defer docVar.Clear()
	docDisp := docVar.ToIDispatch()
	if docDisp == nil {
		return explorerCandidate{}, false
	}

	folderVar, err := oleutil.GetProperty(docDisp, "Folder")
	if err != nil {
		return explorerCandidate{}, false
	}
	defer folderVar.Clear()
	folderDisp := folderVar.ToIDispatch()
	if folderDisp == nil {
		return explorerCandidate{}, false
	}

	selfVar, err := oleutil.GetProperty(folderDisp, "Self")
	if err != nil {
		return explorerCandidate{}, false
	}
	defer selfVar.Clear()
	selfDisp := selfVar.ToIDispatch()
	if selfDisp == nil {
		return explorerCandidate{}, false
	}

	pathVar, err := oleutil.GetProperty(selfDisp, "Path")
	if err != nil {
		return explorerCandidate{}, false
	}
	dirPath := strings.TrimSpace(pathVar.ToString())
	pathVar.Clear()
	if !isDir(dirPath) {
		return explorerCandidate{}, false
	}

	return explorerCandidate{
		path:    dirPath,
		visible: isExplorerTabVisible(itemDisp),
	}, true
}

func isExplorerTabVisible(itemDisp *ole.IDispatch) bool {
	spUnk, err := itemDisp.QueryInterface(iidIServiceProvider)
	if err != nil || spUnk == nil {
		return false
	}
	defer spUnk.Release()

	var sbPtr *ole.IUnknown
	spVTable := *(*[4]uintptr)(unsafe.Pointer(spUnk.RawVTable))
	hr, _, _ := syscall.SyscallN(
		spVTable[vtableQuerySvcIdx],
		uintptr(unsafe.Pointer(spUnk)),
		uintptr(unsafe.Pointer(sidSTopLevelBrowser)),
		uintptr(unsafe.Pointer(iidIShellBrowser)),
		uintptr(unsafe.Pointer(&sbPtr)),
	)
	if hr != 0 || sbPtr == nil {
		return false
	}
	defer sbPtr.Release()

	var tabHWND uintptr
	sbVTable := *(*[4]uintptr)(unsafe.Pointer(sbPtr.RawVTable))
	hr, _, _ = syscall.SyscallN(
		sbVTable[vtableGetWndIdx],
		uintptr(unsafe.Pointer(sbPtr)),
		uintptr(unsafe.Pointer(&tabHWND)),
	)
	if hr != 0 || tabHWND == 0 {
		return false
	}
	vis, _, _ := pIsWindowVisible.Call(tabHWND)
	return vis != 0
}
