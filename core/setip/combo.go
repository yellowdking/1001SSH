package setip

import (
	"bufio"
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/yellowdking/GravitySSH/core/models"
)

// ParseCIDRsFromBytes parses IPv4 and IPv6 CIDRs (or bare IP addresses converted to /32 or /128)
// from a line-oriented text list, ignoring blank lines and '#' comments.
func ParseCIDRsFromBytes(raw []byte) ([]netip.Prefix, error) {
	var out []netip.Prefix
	sc := bufio.NewScanner(bytes.NewReader(raw))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if idx := strings.IndexByte(line, '#'); idx >= 0 {
			line = strings.TrimSpace(line[:idx])
			if line == "" {
				continue
			}
		}
		p, err := parsePrefixOrAddr(line)
		if err != nil {
			return nil, fmt.Errorf("无效网段 %q: %w", line, err)
		}
		out = append(out, p.Masked())
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return out, nil
}

func parsePrefixOrAddr(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return netip.Prefix{}, err
		}
		return p.Masked(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}

// CollapseCIDRs sorts IPv4 and IPv6 prefixes, drops subnets already covered by broader prefixes,
// and recursively merges adjacent sibling prefixes (identical to Python ipaddress.collapse_addresses).
func CollapseCIDRs(prefixes []netip.Prefix) []netip.Prefix {
	if len(prefixes) == 0 {
		return nil
	}
	var v4, v6 []netip.Prefix
	for _, p := range prefixes {
		if !p.IsValid() {
			continue
		}
		addr := p.Addr().Unmap()
		bits := p.Bits()
		if addr.Is4() {
			if p.Addr().Is4In6() && bits >= 96 {
				bits -= 96
			}
			if bits < 0 {
				bits = 0
			}
			if bits > 32 {
				bits = 32
			}
			v4 = append(v4, netip.PrefixFrom(addr, bits).Masked())
		} else {
			v6 = append(v6, netip.PrefixFrom(addr, bits).Masked())
		}
	}
	c4 := collapseSameFamily(v4)
	c6 := collapseSameFamily(v6)
	out := make([]netip.Prefix, 0, len(c4)+len(c6))
	out = append(out, c4...)
	out = append(out, c6...)
	return out
}

func collapseSameFamily(in []netip.Prefix) []netip.Prefix {
	if len(in) == 0 {
		return nil
	}
	sort.Slice(in, func(i, j int) bool {
		cmp := in[i].Addr().Compare(in[j].Addr())
		if cmp != 0 {
			return cmp < 0
		}
		return in[i].Bits() < in[j].Bits()
	})

	stack := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if len(stack) > 0 && prefixContains(stack[len(stack)-1], p) {
			continue
		}
		stack = append(stack, p)
		for len(stack) >= 2 {
			a := stack[len(stack)-2]
			b := stack[len(stack)-1]
			parent, ok := tryMergeSiblings(a, b)
			if !ok {
				break
			}
			stack[len(stack)-2] = parent
			stack = stack[:len(stack)-1]
		}
	}
	return stack
}

func prefixContains(outer, inner netip.Prefix) bool {
	if outer.Bits() > inner.Bits() {
		return false
	}
	return outer.Contains(inner.Addr())
}

func tryMergeSiblings(a, b netip.Prefix) (netip.Prefix, bool) {
	if a.Bits() != b.Bits() || a.Bits() == 0 {
		return netip.Prefix{}, false
	}
	parentBits := a.Bits() - 1
	parent := netip.PrefixFrom(a.Addr(), parentBits).Masked()
	if !parent.Contains(b.Addr()) {
		return netip.Prefix{}, false
	}
	if a.Addr() == b.Addr() {
		return parent, true
	}
	// Because a and b are distinct masked prefixes of length parentBits+1 both inside parent,
	// one has bit (parentBits) == 0 and the other has bit (parentBits) == 1, so their union is exact!
	return parent, true
}

func formatPrefixesText(prefixes []netip.Prefix) []byte {
	var sb strings.Builder
	for _, p := range prefixes {
		sb.WriteString(p.String())
		sb.WriteByte('\n')
	}
	return []byte(sb.String())
}

func writeFileAtomic(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	_ = os.Chmod(tmpName, perm)
	if err := os.Rename(tmpName, path); err != nil {
		_ = os.Remove(path)
		if rErr := os.Rename(tmpName, path); rErr != nil {
			_ = os.Remove(tmpName)
			return rErr
		}
	}
	return nil
}

// RebuildAllComboFiles computes the exact collapsed CIDR union for every saved SetipComboPreset
// AND every multi-region rule in activeRuleRegions, writing <cacheDir>/combos/<comboKey>.txt atomically
// and pruning any stale combo files so combination lists stay 100% fresh whenever lists or combos change.
func RebuildAllComboFiles(cacheDir string, combos []models.SetipComboPreset, activeRuleRegions []string) (int, error) {
	rawDir := filepath.Join(cacheDir, "raw")
	combosDir := filepath.Join(cacheDir, "combos")
	if err := os.MkdirAll(combosDir, 0o755); err != nil {
		return 0, err
	}

	type comboSpec struct {
		key     string
		regions []string
	}
	wanted := make(map[string]comboSpec)

	addSpec := func(customKey string, rawRegions string) error {
		tokens, derivedKey, err := NormalizeRegionTokens(rawRegions)
		if err != nil {
			return err
		}
		key := strings.ToLower(strings.TrimSpace(customKey))
		if key == "" {
			key = derivedKey
		}
		if key == "" {
			return nil
		}
		wanted[key] = comboSpec{
			key:     key,
			regions: tokens,
		}
		if derivedKey != "" && derivedKey != key && len(tokens) > 1 {
			if _, exists := wanted[derivedKey]; !exists {
				wanted[derivedKey] = comboSpec{
					key:     derivedKey,
					regions: tokens,
				}
			}
		}
		return nil
	}

	for _, c := range combos {
		joined := strings.Join(c.Regions, ",")
		if strings.TrimSpace(joined) == "" {
			joined = c.ComboKey
		}
		if strings.TrimSpace(joined) == "" {
			continue
		}
		if err := addSpec(c.ComboKey, joined); err != nil {
			return 0, err
		}
	}

	for _, rr := range activeRuleRegions {
		rr = strings.TrimSpace(rr)
		if rr == "" {
			continue
		}
		tokens, derivedKey, err := NormalizeRegionTokens(rr)
		if err != nil {
			continue
		}
		if len(tokens) > 1 {
			wanted[derivedKey] = comboSpec{
				key:     derivedKey,
				regions: tokens,
			}
		}
	}

	parsedBaseCache := make(map[string][]netip.Prefix)
	loadRegionPrefixes := func(short string) ([]netip.Prefix, error) {
		if cached, ok := parsedBaseCache[short]; ok {
			return cached, nil
		}
		fname, ok := RegionListFileName(short)
		if !ok {
			return nil, fmt.Errorf("未知地区简码: %s", short)
		}
		rawBytes, err := os.ReadFile(filepath.Join(rawDir, fname))
		if err != nil {
			return nil, fmt.Errorf("读取基础 IP 库 %s 失败: %w", fname, err)
		}
		pfxs, err := ParseCIDRsFromBytes(rawBytes)
		if err != nil {
			return nil, fmt.Errorf("解析基础 IP 库 %s 失败: %w", fname, err)
		}
		collapsed := CollapseCIDRs(pfxs)
		parsedBaseCache[short] = collapsed
		return collapsed, nil
	}

	keys := make([]string, 0, len(wanted))
	for k := range wanted {
		keys = append(keys, k)
	}
	sort.Strings(keys)

	builtCount := 0
	keepFiles := make(map[string]bool, len(keys))
	for _, key := range keys {
		spec := wanted[key]
		var union []netip.Prefix
		for _, reg := range spec.regions {
			pfxs, err := loadRegionPrefixes(reg)
			if err != nil {
				return builtCount, err
			}
			union = append(union, pfxs...)
		}
		collapsed := CollapseCIDRs(union)
		if len(collapsed) == 0 {
			return builtCount, fmt.Errorf("地区组合 %s 合并结果为空", key)
		}
		fileName := key + ".txt"
		if err := writeFileAtomic(filepath.Join(combosDir, fileName), formatPrefixesText(collapsed), 0o644); err != nil {
			return builtCount, err
		}
		keepFiles[fileName] = true
		builtCount++
	}

	// Clean stale combo files that are no longer referenced.
	if ents, err := os.ReadDir(combosDir); err == nil {
		for _, ent := range ents {
			if ent.IsDir() || !strings.HasSuffix(ent.Name(), ".txt") {
				continue
			}
			if !keepFiles[ent.Name()] {
				_ = os.Remove(filepath.Join(combosDir, ent.Name()))
			}
		}
	}

	return builtCount, nil
}
