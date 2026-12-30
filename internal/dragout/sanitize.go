package dragout

import "strings"

// SanitizeLocalFileName replaces characters illegal in Windows filenames
// and guards against empty/traversal names.
func SanitizeLocalFileName(name string) string {
	s := strings.TrimSpace(name)
	replacer := strings.NewReplacer(
		"<", "_",
		">", "_",
		":", "_",
		`"`, "_",
		"/", "_",
		`\`, "_",
		"|", "_",
		"?", "_",
		"*", "_",
	)
	s = replacer.Replace(s)
	s = strings.TrimRight(s, " .")
	if s == "" || s == "." || s == ".." {
		return "download"
	}
	return s
}
