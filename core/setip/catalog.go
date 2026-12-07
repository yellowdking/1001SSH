package setip

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/yellowdking/GravitySSH/core/models"
)

// Exact 34 provinces table matching yellowdking/setip (GB/T 2260 + ISO 3166-2:CN).
var provinceCatalog = []models.SetipProvinceInfo{
	{Index: 1, Code: "110000", Name: "北京", Short: "bj"},
	{Index: 2, Code: "120000", Name: "天津", Short: "tj"},
	{Index: 3, Code: "130000", Name: "河北", Short: "he"},
	{Index: 4, Code: "140000", Name: "山西", Short: "sx"},
	{Index: 5, Code: "150000", Name: "内蒙古", Short: "nm"},
	{Index: 6, Code: "210000", Name: "辽宁", Short: "ln"},
	{Index: 7, Code: "220000", Name: "吉林", Short: "jl"},
	{Index: 8, Code: "230000", Name: "黑龙江", Short: "hl"},
	{Index: 9, Code: "310000", Name: "上海", Short: "sh"},
	{Index: 10, Code: "320000", Name: "江苏", Short: "js"},
	{Index: 11, Code: "330000", Name: "浙江", Short: "zj"},
	{Index: 12, Code: "340000", Name: "安徽", Short: "ah"},
	{Index: 13, Code: "350000", Name: "福建", Short: "fj"},
	{Index: 14, Code: "360000", Name: "江西", Short: "jx"},
	{Index: 15, Code: "370000", Name: "山东", Short: "sd"},
	{Index: 16, Code: "410000", Name: "河南", Short: "ha"},
	{Index: 17, Code: "420000", Name: "湖北", Short: "hb"},
	{Index: 18, Code: "430000", Name: "湖南", Short: "hn"},
	{Index: 19, Code: "440000", Name: "广东", Short: "gd"},
	{Index: 20, Code: "450000", Name: "广西", Short: "gx"},
	{Index: 21, Code: "460000", Name: "海南", Short: "hi"},
	{Index: 22, Code: "500000", Name: "重庆", Short: "cq"},
	{Index: 23, Code: "510000", Name: "四川", Short: "sc"},
	{Index: 24, Code: "520000", Name: "贵州", Short: "gz"},
	{Index: 25, Code: "530000", Name: "云南", Short: "yn"},
	{Index: 26, Code: "540000", Name: "西藏", Short: "xz"},
	{Index: 27, Code: "610000", Name: "陕西", Short: "sn"},
	{Index: 28, Code: "620000", Name: "甘肃", Short: "gs"},
	{Index: 29, Code: "630000", Name: "青海", Short: "qh"},
	{Index: 30, Code: "640000", Name: "宁夏", Short: "nx"},
	{Index: 31, Code: "650000", Name: "新疆", Short: "xj"},
	{Index: 32, Code: "710000", Name: "台湾", Short: "tw"},
	{Index: 33, Code: "810000", Name: "香港", Short: "hk"},
	{Index: 34, Code: "820000", Name: "澳门", Short: "mo"},
}

var (
	provIndexToShort = map[int]string{}
	provCodeToShort  = map[string]string{}
	provShortToCode  = map[string]string{}
	provShortToName  = map[string]string{}
	provNameToShort  = map[string]string{}
)

func init() {
	for _, p := range provinceCatalog {
		provIndexToShort[p.Index] = p.Short
		provCodeToShort[p.Code] = p.Short
		provShortToCode[p.Short] = p.Code
		provShortToName[p.Short] = p.Name
		provNameToShort[p.Name] = p.Short
	}
	provShortToCode["china"] = "china"
	provShortToName["china"] = "全国除港澳台"
	provShortToCode["cn"] = "cn"
	provShortToName["cn"] = "全国"
}

// Provinces returns a fresh copy of the 34-province catalog.
func Provinces() []models.SetipProvinceInfo {
	out := make([]models.SetipProvinceInfo, len(provinceCatalog))
	copy(out, provinceCatalog)
	return out
}

// BuiltinRegionPresets returns the two built-in country-wide presets ("china" and "cn").
func BuiltinRegionPresets() []models.SetipProvinceInfo {
	return []models.SetipProvinceInfo{
		{Index: 0, Code: "china", Name: "全国除港澳台", Short: "china"},
		{Index: 0, Code: "cn", Name: "全国", Short: "cn"},
	}
}

// RegionListFileName maps a canonical short region token ("bj", "china", "cn") to its raw cache filename ("110000.txt", "china.txt", "cn.txt").
func RegionListFileName(short string) (string, bool) {
	code, ok := provShortToCode[strings.ToLower(strings.TrimSpace(short))]
	if !ok {
		return "", false
	}
	return code + ".txt", true
}

// RegionDisplayName returns the human-readable Chinese name for a canonical short code.
func RegionDisplayName(short string) string {
	if name, ok := provShortToName[strings.ToLower(strings.TrimSpace(short))]; ok {
		return name
	}
	return short
}

// ResolveSingleRegionToken resolves a single region identifier (1..34 index, 6-digit GB/T 2260 code,
// Chinese province name with or without行政区 suffix, 2-letter short code, "china", or "cn") into its canonical short token.
func ResolveSingleRegionToken(raw string) (string, error) {
	tok := strings.TrimSpace(raw)
	if tok == "" {
		return "", fmt.Errorf("地区标识不能为空")
	}
	lower := strings.ToLower(tok)

	switch lower {
	case "china", "全国除港澳台", "中国大陆", "中国内地", "内地", "大陆":
		return "china", nil
	case "cn", "全国", "中国含港澳台", "全中国", "中国":
		return "cn", nil
	}

	// 1..34 numeric index (ignoring leading zeros)
	if isAllDigits(lower) {
		if len(lower) == 6 {
			if s, ok := provCodeToShort[lower]; ok {
				return s, nil
			}
		}
		if n, err := strconv.Atoi(lower); err == nil && n >= 1 && n <= 34 {
			if s, ok := provIndexToShort[n]; ok {
				return s, nil
			}
		}
	}

	if s, ok := provShortToCode[lower]; ok && s != "" {
		return lower, nil
	}

	stripped := tok
	for _, suffix := range []string{"维吾尔自治区", "壮族自治区", "回族自治区", "特别行政区", "自治区", "省", "市"} {
		stripped = strings.TrimSuffix(stripped, suffix)
	}
	if s, ok := provNameToShort[stripped]; ok {
		return s, nil
	}

	return "", fmt.Errorf("无法识别的地区: %s", tok)
}

func isAllDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

// NormalizeRegionTokens parses comma/underscore/whitespace/Chinese-punctuation separated region inputs,
// deduplicating in user order while also returning a deterministic sorted ComboKey (e.g. "gx,gd,hb" -> ["gx","gd","hb"], "gd_gx_hb").
func NormalizeRegionTokens(raw string) ([]string, string, error) {
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		switch r {
		case ',', '_', ' ', '\t', '\r', '\n', ';', '+', '，', '、', '；':
			return true
		default:
			return false
		}
	})
	if len(parts) == 0 {
		return nil, "", fmt.Errorf("地区输入不能为空")
	}

	seen := make(map[string]bool, len(parts))
	ordered := make([]string, 0, len(parts))
	for _, p := range parts {
		if strings.TrimSpace(p) == "" {
			continue
		}
		short, err := ResolveSingleRegionToken(p)
		if err != nil {
			return nil, "", err
		}
		if !seen[short] {
			seen[short] = true
			ordered = append(ordered, short)
		}
	}
	if len(ordered) == 0 {
		return nil, "", fmt.Errorf("地区输入不能为空")
	}

	sorted := make([]string, len(ordered))
	copy(sorted, ordered)
	sort.Strings(sorted)
	comboKey := strings.Join(sorted, "_")
	return ordered, comboKey, nil
}
