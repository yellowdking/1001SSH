package sshclient

// safeJoinLocalForOS keeps the iOS argument order; see safeJoinLocalForGOOS.
func safeJoinLocalForOS(absRoot, tarEntryName, goos string) (string, error) {
	return safeJoinLocalForGOOS(goos, absRoot, tarEntryName)
}
