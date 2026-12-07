package sshclient

// isIncompleteCSIParams / isIncompleteEscape report whether a trailing byte window ends
// inside an unterminated escape sequence (conservative variant of isCompleteANSISequence).
func isIncompleteCSIParams(params []byte) bool {
	for _, b := range params {
		if b >= 0x40 && b <= 0x7e {
			return false
		}
		if b < 0x20 || b > 0x3f {
			return false
		}
	}
	return true
}

func isIncompleteEscape(seq []byte) bool {
	if len(seq) <= 1 {
		return true
	}
	b1 := seq[1]
	switch {
	case b1 == '[':
		return isIncompleteCSIParams(seq[2:])
	case b1 == 'O' || b1 == '(' || b1 == ')' || b1 == '*' || b1 == '+':
		return len(seq) < 3
	case b1 >= 0x20 && b1 <= 0x2f:
		for _, b := range seq[2:] {
			if b >= 0x30 && b <= 0x7e {
				return false
			}
			if b < 0x20 || b > 0x2f {
				return false
			}
		}
		return true
	case b1 == ']' || b1 == 'P' || b1 == 'X' || b1 == '^' || b1 == '_':
		for j := 2; j < len(seq); j++ {
			if seq[j] == 0x07 || seq[j] == 0x9c {
				return false
			}
			if j+1 < len(seq) && seq[j] == 0xc2 && seq[j+1] == 0x9c {
				return false
			}
		}
		return true
	default:
		return false
	}
}
