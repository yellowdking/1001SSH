//go:build windows

package systray

import (
	"os"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

const (
	appMutexName  = `Local\1001SSH_AppMutex_8F6B1001`
	trayClassName = "1001SSHTrayWindow"

	wmNull            = 0x0000
	wmDestroy         = 0x0002
	wmClose           = 0x0010
	wmQueryEndSession = 0x0011
	wmEndSession      = 0x0016
	wmUser            = 0x0400
	wmTrayCallback    = wmUser + 1
	wmTrayStop        = wmUser + 2

	wmLButtonUp     = 0x0202
	wmLButtonDblClk = 0x0203
	wmRButtonUp     = 0x0205
	wmContextMenu   = 0x007B

	nimAdd    = 0x00000000
	nimDelete = 0x00000002

	nifMessage = 0x00000001
	nifIcon    = 0x00000002
	nifTip     = 0x00000004

	mfString    = 0x00000000
	mfSeparator = 0x00000800

	tpmRightButton = 0x0002
	tpmNoNotify    = 0x0080
	tpmReturnCmd   = 0x0100

	swRestore      = 9
	idiApplication = 32512

	menuCmdShow = 1
	menuCmdLock = 2
	menuCmdQuit = 3
)

type Options struct {
	Tooltip     string
	WindowTitle string
	MutexName   string
	CanLock     func() bool
	OnShow      func()
	OnToggle    func()
	OnLock      func()
	OnQuit      func()
}

type winGUID struct {
	Data1 uint32
	Data2 uint16
	Data3 uint16
	Data4 [8]byte
}

type notifyIconDataW struct {
	CbSize           uint32
	HWnd             uintptr
	UID              uint32
	UFlags           uint32
	UCallbackMessage uint32
	HIcon            uintptr
	SzTip            [128]uint16
	DwState          uint32
	DwStateMask      uint32
	SzInfo           [256]uint16
	UVersion         uint32
	SzInfoTitle      [64]uint16
	DwInfoFlags      uint32
	GuidItem         winGUID
	HBalloonIcon     uintptr
}

type wndClassExW struct {
	CbSize        uint32
	Style         uint32
	LpfnWndProc   uintptr
	CbClsExtra    int32
	CbWndExtra    int32
	HInstance     uintptr
	HIcon         uintptr
	HCursor       uintptr
	HbrBackground uintptr
	LpszMenuName  *uint16
	LpszClassName *uint16
	HIconSm       uintptr
}

type winPoint struct {
	X int32
	Y int32
}

type winMsg struct {
	HWnd    uintptr
	Message uint32
	WParam  uintptr
	LParam  uintptr
	Time    uint32
	Pt      winPoint
}

var (
	kernel32 = syscall.NewLazyDLL("kernel32.dll")
	user32   = syscall.NewLazyDLL("user32.dll")
	shell32  = syscall.NewLazyDLL("shell32.dll")

	pGetModuleHandleW         = kernel32.NewProc("GetModuleHandleW")
	pGetCurrentProcessId      = kernel32.NewProc("GetCurrentProcessId")
	pCreateMutexW             = kernel32.NewProc("CreateMutexW")
	pCloseHandle              = kernel32.NewProc("CloseHandle")
	pShellNotifyIconW         = shell32.NewProc("Shell_NotifyIconW")
	pExtractIconExW           = shell32.NewProc("ExtractIconExW")
	pRegisterClassExW         = user32.NewProc("RegisterClassExW")
	pCreateWindowExW          = user32.NewProc("CreateWindowExW")
	pDefWindowProcW           = user32.NewProc("DefWindowProcW")
	pGetMessageW              = user32.NewProc("GetMessageW")
	pTranslateMessage         = user32.NewProc("TranslateMessage")
	pDispatchMessageW         = user32.NewProc("DispatchMessageW")
	pPostMessageW             = user32.NewProc("PostMessageW")
	pPostQuitMessage          = user32.NewProc("PostQuitMessage")
	pDestroyWindow            = user32.NewProc("DestroyWindow")
	pLoadIconW                = user32.NewProc("LoadIconW")
	pDestroyIcon              = user32.NewProc("DestroyIcon")
	pCreatePopupMenu          = user32.NewProc("CreatePopupMenu")
	pAppendMenuW              = user32.NewProc("AppendMenuW")
	pDestroyMenu              = user32.NewProc("DestroyMenu")
	pGetCursorPos             = user32.NewProc("GetCursorPos")
	pSetForegroundWindow      = user32.NewProc("SetForegroundWindow")
	pTrackPopupMenu           = user32.NewProc("TrackPopupMenu")
	pRegisterWindowMessageW   = user32.NewProc("RegisterWindowMessageW")
	pFindWindowExW            = user32.NewProc("FindWindowExW")
	pGetWindowThreadProcessId = user32.NewProc("GetWindowThreadProcessId")
	pIsWindowVisible          = user32.NewProc("IsWindowVisible")
	pIsIconic                 = user32.NewProc("IsIconic")
	pGetForegroundWindow      = user32.NewProc("GetForegroundWindow")
	pShowWindow               = user32.NewProc("ShowWindow")

	registerOnce     sync.Once
	wndProcPtr       uintptr
	wmTaskbarCreated uint32

	traysMu     sync.RWMutex
	activeTrays = map[uintptr]*Tray{}
)

type Tray struct {
	opts      Options
	mu        sync.Mutex
	hwnd      uintptr
	mutexH    uintptr
	iconH     uintptr
	ownIcon   bool
	stopped   bool
	done      chan struct{}
	readyOnce sync.Once
	ready     chan struct{}
}

func Start(opts Options) *Tray {
	if opts.Tooltip == "" {
		opts.Tooltip = "1001SSH"
	}
	if opts.WindowTitle == "" {
		opts.WindowTitle = "1001SSH"
	}
	t := &Tray{
		opts:  opts,
		done:  make(chan struct{}),
		ready: make(chan struct{}),
	}
	mName := opts.MutexName
	if mName == "" {
		mName = appMutexName
	}
	mutexName, _ := syscall.UTF16PtrFromString(mName)
	mh, _, _ := pCreateMutexW.Call(0, 0, uintptr(unsafe.Pointer(mutexName)))
	t.mutexH = mh

	go t.runLoop()
	<-t.ready
	return t
}

func (t *Tray) Stop() {
	if t == nil {
		return
	}
	t.mu.Lock()
	if t.stopped {
		t.mu.Unlock()
		return
	}
	t.stopped = true
	hwnd := t.hwnd
	mh := t.mutexH
	t.mutexH = 0
	t.mu.Unlock()

	if hwnd != 0 {
		pPostMessageW.Call(hwnd, wmTrayStop, 0, 0)
	}
	<-t.done
	if mh != 0 {
		pCloseHandle.Call(mh)
	}
}

func ensureClassRegistered(hInst uintptr) {
	registerOnce.Do(func() {
		wndProcPtr = syscall.NewCallback(trayWndProc)
		tbName, _ := syscall.UTF16PtrFromString("TaskbarCreated")
		r, _, _ := pRegisterWindowMessageW.Call(uintptr(unsafe.Pointer(tbName)))
		wmTaskbarCreated = uint32(r)

		clsPtr, _ := syscall.UTF16PtrFromString(trayClassName)
		wc := wndClassExW{
			CbSize:        uint32(unsafe.Sizeof(wndClassExW{})),
			LpfnWndProc:   wndProcPtr,
			HInstance:     hInst,
			LpszClassName: clsPtr,
		}
		pRegisterClassExW.Call(uintptr(unsafe.Pointer(&wc)))
	})
}

func loadTrayIcon() (uintptr, bool) {
	if exe, err := os.Executable(); err == nil && exe != "" {
		exePtr, _ := syscall.UTF16PtrFromString(exe)
		var smallIcon uintptr
		n, _, _ := pExtractIconExW.Call(uintptr(unsafe.Pointer(exePtr)), 0, 0, uintptr(unsafe.Pointer(&smallIcon)), 1)
		if n > 0 && smallIcon != 0 {
			return smallIcon, true
		}
	}
	fallback, _, _ := pLoadIconW.Call(0, idiApplication)
	return fallback, false
}

func (t *Tray) makeNID(hwnd uintptr) notifyIconDataW {
	nid := notifyIconDataW{
		CbSize:           uint32(unsafe.Sizeof(notifyIconDataW{})),
		HWnd:             hwnd,
		UID:              1,
		UFlags:           nifMessage | nifIcon | nifTip,
		UCallbackMessage: wmTrayCallback,
		HIcon:            t.iconH,
	}
	tip, _ := syscall.UTF16FromString(t.opts.Tooltip)
	copy(nid.SzTip[:len(nid.SzTip)-1], tip)
	return nid
}

func (t *Tray) runLoop() {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	defer close(t.done)

	hInst, _, _ := pGetModuleHandleW.Call(0)
	ensureClassRegistered(hInst)

	clsPtr, _ := syscall.UTF16PtrFromString(trayClassName)
	titlePtr, _ := syscall.UTF16PtrFromString(t.opts.Tooltip)
	hwnd, _, _ := pCreateWindowExW.Call(
		0,
		uintptr(unsafe.Pointer(clsPtr)),
		uintptr(unsafe.Pointer(titlePtr)),
		0,
		0, 0, 0, 0,
		0, 0, hInst, 0,
	)
	if hwnd == 0 {
		t.readyOnce.Do(func() { close(t.ready) })
		return
	}

	iconH, ownIcon := loadTrayIcon()
	t.mu.Lock()
	t.hwnd = hwnd
	t.iconH = iconH
	t.ownIcon = ownIcon
	alreadyStopped := t.stopped
	t.mu.Unlock()

	traysMu.Lock()
	activeTrays[hwnd] = t
	traysMu.Unlock()

	nid := t.makeNID(hwnd)
	if !alreadyStopped {
		pShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
	}
	t.readyOnce.Do(func() { close(t.ready) })

	if alreadyStopped {
		pPostMessageW.Call(hwnd, wmTrayStop, 0, 0)
	}

	var msg winMsg
	for {
		ret, _, _ := pGetMessageW.Call(uintptr(unsafe.Pointer(&msg)), 0, 0, 0)
		if int32(ret) <= 0 {
			break
		}
		pTranslateMessage.Call(uintptr(unsafe.Pointer(&msg)))
		pDispatchMessageW.Call(uintptr(unsafe.Pointer(&msg)))
	}

	pShellNotifyIconW.Call(nimDelete, uintptr(unsafe.Pointer(&nid)))

	traysMu.Lock()
	delete(activeTrays, hwnd)
	traysMu.Unlock()

	t.mu.Lock()
	t.hwnd = 0
	ic := t.iconH
	own := t.ownIcon
	t.iconH = 0
	t.ownIcon = false
	t.mu.Unlock()

	if own && ic != 0 {
		pDestroyIcon.Call(ic)
	}
}

func (t *Tray) showContextMenu(hwnd uintptr) {
	menu, _, _ := pCreatePopupMenu.Call()
	if menu == 0 {
		return
	}
	defer pDestroyMenu.Call(menu)

	showTxt, _ := syscall.UTF16PtrFromString("打开主窗口")
	pAppendMenuW.Call(menu, mfString, menuCmdShow, uintptr(unsafe.Pointer(showTxt)))

	if t.opts.CanLock != nil && t.opts.CanLock() {
		lockTxt, _ := syscall.UTF16PtrFromString("立即锁定")
		pAppendMenuW.Call(menu, mfString, menuCmdLock, uintptr(unsafe.Pointer(lockTxt)))
	}

	pAppendMenuW.Call(menu, mfSeparator, 0, 0)

	quitTxt, _ := syscall.UTF16PtrFromString("退出")
	pAppendMenuW.Call(menu, mfString, menuCmdQuit, uintptr(unsafe.Pointer(quitTxt)))

	var pt winPoint
	pGetCursorPos.Call(uintptr(unsafe.Pointer(&pt)))
	pSetForegroundWindow.Call(hwnd)

	cmd, _, _ := pTrackPopupMenu.Call(
		menu,
		tpmReturnCmd|tpmNoNotify|tpmRightButton,
		uintptr(pt.X),
		uintptr(pt.Y),
		0,
		hwnd,
		0,
	)
	pPostMessageW.Call(hwnd, wmNull, 0, 0)

	switch cmd {
	case menuCmdShow:
		if t.opts.OnShow != nil {
			go t.opts.OnShow()
		}
	case menuCmdLock:
		if t.opts.OnLock != nil {
			go t.opts.OnLock()
		}
	case menuCmdQuit:
		if t.opts.OnQuit != nil {
			go t.opts.OnQuit()
		}
	}
}

func trayWndProc(hwnd uintptr, msg uint32, wParam, lParam uintptr) uintptr {
	traysMu.RLock()
	t := activeTrays[hwnd]
	traysMu.RUnlock()

	if t != nil {
		if wmTaskbarCreated != 0 && msg == wmTaskbarCreated {
			nid := t.makeNID(hwnd)
			pShellNotifyIconW.Call(nimAdd, uintptr(unsafe.Pointer(&nid)))
			return 0
		}
		switch msg {
		case wmTrayCallback:
			switch uint32(lParam & 0xffff) {
			case wmLButtonUp, wmLButtonDblClk:
				if t.opts.OnToggle != nil {
					go t.opts.OnToggle()
				}
				return 0
			case wmRButtonUp, wmContextMenu:
				t.showContextMenu(hwnd)
				return 0
			}
		case wmTrayStop:
			pDestroyWindow.Call(hwnd)
			return 0
		case wmClose, wmEndSession:
			if t.opts.OnQuit != nil {
				go t.opts.OnQuit()
			}
			return 0
		case wmQueryEndSession:
			return 1
		case wmDestroy:
			pPostQuitMessage.Call(0)
			return 0
		}
	}
	r, _, _ := pDefWindowProcW.Call(hwnd, uintptr(msg), wParam, lParam)
	return r
}

func findOwnMainWindow(windowTitle string) uintptr {
	pidR, _, _ := pGetCurrentProcessId.Call()
	myPID := uint32(pidR)
	titlePtr, _ := syscall.UTF16PtrFromString(windowTitle)
	var hwnd uintptr
	for {
		r, _, _ := pFindWindowExW.Call(0, hwnd, 0, uintptr(unsafe.Pointer(titlePtr)))
		if r == 0 {
			return 0
		}
		hwnd = r
		var pid uint32
		pGetWindowThreadProcessId.Call(hwnd, uintptr(unsafe.Pointer(&pid)))
		if pid == myPID {
			// Skip our own hidden tray window.
			traysMu.RLock()
			_, isTray := activeTrays[hwnd]
			traysMu.RUnlock()
			if !isTray {
				return hwnd
			}
		}
	}
}

// IsForegroundVisible reports whether the app's main window is currently visible,
// non-minimized, and the active foreground window.
func IsForegroundVisible(windowTitle string) bool {
	hwnd := findOwnMainWindow(windowTitle)
	if hwnd == 0 {
		return false
	}
	vis, _, _ := pIsWindowVisible.Call(hwnd)
	if vis == 0 {
		return false
	}
	ico, _, _ := pIsIconic.Call(hwnd)
	if ico != 0 {
		return false
	}
	fg, _, _ := pGetForegroundWindow.Call()
	return fg == hwnd
}

// IsMinimizedOrHidden reports whether the app's main window exists and is
// currently hidden (e.g. minimized to tray) or minimized to the taskbar.
// Returns false when no main window exists (e.g. headless unit tests).
func IsMinimizedOrHidden(windowTitle string) bool {
	hwnd := findOwnMainWindow(windowTitle)
	if hwnd == 0 {
		return false
	}
	vis, _, _ := pIsWindowVisible.Call(hwnd)
	if vis == 0 {
		return true
	}
	ico, _, _ := pIsIconic.Call(hwnd)
	return ico != 0
}

// BringWindowToFront restores and activates the current process's main window.
func BringWindowToFront(windowTitle string) {
	hwnd := findOwnMainWindow(windowTitle)
	if hwnd == 0 {
		return
	}
	ico, _, _ := pIsIconic.Call(hwnd)
	if ico != 0 {
		pShowWindow.Call(hwnd, swRestore)
	}
	pSetForegroundWindow.Call(hwnd)
}
