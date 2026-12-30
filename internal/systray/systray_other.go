//go:build !windows

package systray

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

type Tray struct{}

func Start(_ Options) *Tray { return &Tray{} }

func (t *Tray) Stop() {}

func IsForegroundVisible(_ string) bool { return false }

func IsMinimizedOrHidden(_ string) bool { return false }

func BringWindowToFront(_ string) {}
