package main

import (
	"embed"
	"log"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/menu"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/mac"
	"github.com/wailsapp/wails/v2/pkg/options/windows"

	"github.com/yellowdking/1001SSH/internal/dpi"
)

// AppVersion can be overridden at build time via -ldflags "-X main.AppVersion=..."
var AppVersion = "2.11.6"

//go:embed all:frontend/dist
var assets embed.FS

func resolveSandboxConfig(args []string) (bool, string) {
	enabled := false
	customDir := ""
	envFlag := strings.ToLower(strings.TrimSpace(os.Getenv("SSH1001_SANDBOX")))
	if envFlag == "1" || envFlag == "true" || envFlag == "yes" {
		enabled = true
	}
	if envDir := strings.TrimSpace(os.Getenv("SSH1001_SANDBOX_DIR")); envDir != "" {
		enabled = true
		customDir = envDir
	}
	for _, arg := range args {
		switch {
		case arg == "--sandbox" || arg == "-sandbox":
			enabled = true
		case strings.HasPrefix(arg, "--sandbox="):
			enabled = true
			if v := strings.TrimSpace(strings.TrimPrefix(arg, "--sandbox=")); v != "" {
				customDir = v
			}
		case strings.HasPrefix(arg, "-sandbox="):
			enabled = true
			if v := strings.TrimSpace(strings.TrimPrefix(arg, "-sandbox=")); v != "" {
				customDir = v
			}
		}
	}
	return enabled, customDir
}

func resolveSandboxBaseDir(customDir string) string {
	if strings.TrimSpace(customDir) != "" {
		dir := filepath.Clean(strings.TrimSpace(customDir))
		_ = os.MkdirAll(dir, 0o700)
		return dir
	}
	cfgDir, err := os.UserConfigDir()
	if err != nil || cfgDir == "" {
		return ""
	}
	dir := filepath.Join(cfgDir, "1001SSH-DevSandbox")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return ""
	}
	return dir
}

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

	sandbox, sandboxCustomDir := resolveSandboxConfig(os.Args[1:])
	windowTitle := "1001SSH"
	singleInstanceID := "8F6B1001-5548-4C3A-9E21-100153534800"
	webviewDataPath := resolveWebviewUserDataPath()
	if sandbox {
		windowTitle = "1001SSH (Dev)"
		singleInstanceID = "8F6B1001-5548-4C3A-9E21-100153534800-SANDBOX"
		sandboxDir := resolveSandboxBaseDir(sandboxCustomDir)
		app.sandbox = true
		app.windowTitle = windowTitle
		if sandboxDir != "" {
			app.vaultPath = filepath.Join(sandboxDir, "gsshconfig", "vault.gsv")
			app.cacheDir = filepath.Join(sandboxDir, "cache")
			webviewDataPath = filepath.Join(sandboxDir, "webview2")
			_ = os.MkdirAll(webviewDataPath, 0o700)
		}
	}

	var appMenu *menu.Menu
	if runtime.GOOS == "darwin" {
		appMenu = menu.NewMenuFromItems(
			menu.AppMenu(),
			menu.EditMenu(),
			menu.WindowMenu(),
		)
	}

	err := wails.Run(&options.App{
		Title:            windowTitle,
		Width:            1380,
		Height:           860,
		MinWidth:         860,
		MinHeight:        540,
		Menu:             appMenu,
		BackgroundColour: &options.RGBA{R: 13, G: 17, B: 23, A: 255},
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
			UniqueId: singleInstanceID,
			OnSecondInstanceLaunch: func(_ options.SecondInstanceData) {
				app.ShowMainWindow()
			},
		},
		Bind: []any{
			app,
		},
		Mac: &mac.Options{
			TitleBar:                     mac.TitleBarDefault(),
			Appearance:                   mac.NSAppearanceNameDarkAqua,
			DisableEscapeExitsFullscreen: true,
			About: &mac.AboutInfo{
				Title:   windowTitle,
				Message: "v" + AppVersion,
			},
		},
		Windows: &windows.Options{
			WebviewIsTransparent: false,
			WindowIsTranslucent:  false,
			WebviewGpuIsDisabled: true,
			DisablePinchZoom:     true,
			WebviewUserDataPath:  webviewDataPath,
			Theme:                windows.Dark,
			CustomTheme: &windows.ThemeSettings{
				DarkModeTitleBar:   windows.RGB(10, 13, 19),
				DarkModeTitleText:  windows.RGB(232, 238, 248),
				DarkModeBorder:     windows.RGB(32, 41, 58),
				LightModeTitleBar:  windows.RGB(236, 240, 246),
				LightModeTitleText: windows.RGB(15, 23, 42),
				LightModeBorder:    windows.RGB(218, 226, 237),
			},
		},
	})
	if err != nil {
		log.Fatalf("1001SSH startup error: %v", err)
	}
}
