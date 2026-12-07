package updater

import "strings"

// selectMobileAsset picks .ipa (ios) or .apk (android) assets, preferring
// unsigned/universal builds when several exist.
func selectMobileAsset(goos string, assets []ghAsset, pathPrefix string) string {
	suffix := ".apk"
	if goos == "ios" {
		suffix = ".ipa"
	}
	var preferred, any string
	for _, a := range assets {
		dl := strings.TrimSpace(a.BrowserDownloadURL)
		if !isTrustedRepoURL(dl, pathPrefix) {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(a.Name))
		if !strings.HasSuffix(name, suffix) {
			continue
		}
		if any == "" {
			any = dl
		}
		if preferred == "" && (strings.Contains(name, "unsigned") || strings.Contains(name, "universal") || strings.Contains(name, "release")) {
			preferred = dl
		}
	}
	if preferred != "" {
		return preferred
	}
	return any
}
