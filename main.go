package main

import (
	"embed"
	"log"
	"os"
	"path/filepath"
	"runtime"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/menu"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"github.com/yellowdking/1001SSH/internal/dpi"
)

// AppVersion can be overridden at build time via -ldflags "-X main.AppVersion=..."
var AppVersion = "2.8.4"

//go:embed all:frontend/dist
var assets embed.FS

func resolveWebviewUserDataPath() string {
	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		return ""
	}
	dir := filepath.Join(cfgDir, "1001SSH")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	return dir
}

func main() {
	dpi.EnablePerMonitorV2()
	app := NewApp()

	var appMenu *menu.Menu
	if runtime.GOOS == "darwin" {
		appMenu = menu.NewMenuFromItems(
			menu.AppMenu(),
			menu.EditMenu(),
			menu.WindowMenu(),
		)
	}

	err := wails.Run(&options.App{
		Title:            "1001SSH",
		Width:            1380,
		Height:           860,
		MinWidth:         860,
		MinHeight:        540,
		Menu:             appMenu,
		BackgroundColour: &options.RGBA{R: 198, G: 208, B: 210, A: 255},
		DragAndDrop: &options.DragAndDrop{
			EnableFileDrop:     true,
			DisableWebViewDrop: false,
		},
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		OnStartup:     app.startup,
		OnBeforeClose: app.beforeClose,
		OnShutdown:    app.shutdown,
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "8F6B1001-5548-4C3A-9E21-100153534800",
			OnSecondInstanceLaunch: func(_ options.SecondInstanceData) {
				app.ShowMainWindow()
			},
		},
		Bind: []any{
			app,
		},
		Mac: &mac.Options{
			TitleBar:                     mac.TitleBarDefault(),
			Appearance:                   mac.NSAppearanceNameAqua,
			DisableEscapeExitsFullscreen: true,
			About: &mac.AboutInfo{
				Title:   "1001SSH",
				Message: "v" + AppVersion,
			},
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			DisablePinchZoom:     true,
			WebviewUserDataPath:  resolveWebviewUserDataPath(),
			Theme:                windows.Light,
			CustomTheme: &windows.ThemeSettings{
				DarkModeTitleBar:   windows.RGB(186, 197, 200),
				DarkModeTitleText:  windows.RGB(19, 32, 36),
				DarkModeBorder:     windows.RGB(160, 176, 180),
				LightModeTitleBar:  windows.RGB(186, 197, 200),
				LightModeTitleText: windows.RGB(19, 32, 36),
				LightModeBorder:    windows.RGB(160, 176, 180),
			},
		},
	})
	if err != nil {
		log.Fatalf("1001SSH startup error: %v", err)
	}
}
