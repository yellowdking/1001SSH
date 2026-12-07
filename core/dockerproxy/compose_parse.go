package dockerproxy

import (
	"regexp"
	"strings"
)

// ComposeServiceImage represents an extracted service -> image entry from a docker-compose YAML file.
type ComposeServiceImage struct {
	Service string
	Image   string
}

var envVarRe = regexp.MustCompile(`\$\$|\$\{([A-Za-z_][A-Za-z0-9_]*)(?:(:-|-|:\+|\+)([^}]*))?\}|\$([A-Za-z_][A-Za-z0-9_]*)`)

// ParseDotEnv parses a standard Docker Compose .env file into a key-value map.
func ParseDotEnv(raw string) map[string]string {
	env := make(map[string]string)
	lines := strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n")
	for _, rawLine := range lines {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		line = strings.TrimSpace(line)
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		v = stripInlineCommentAndUnquote(strings.TrimSpace(v))
		env[k] = v
	}
	return env
}

// InterpolateComposeEnv expands ${VAR}, $VAR, ${VAR:-default}, ${VAR-default}, and $$ escapes using env.
func InterpolateComposeEnv(input string, env map[string]string) string {
	return envVarRe.ReplaceAllStringFunc(input, func(match string) string {
		if match == "$$" {
			return "$"
		}
		sub := envVarRe.FindStringSubmatch(match)
		if len(sub) < 5 {
			return match
		}
		if sub[4] != "" {
			// $VAR
			return env[sub[4]]
		}
		name := sub[1]
		op := sub[2]
		fallback := sub[3]
		val, exists := env[name]
		switch op {
		case ":-":
			if !exists || val == "" {
				return fallback
			}
			return val
		case "-":
			if !exists {
				return fallback
			}
			return val
		case ":+":
			if exists && val != "" {
				return fallback
			}
			return ""
		case "+":
			if exists {
				return fallback
			}
			return ""
		default:
			return val
		}
	})
}

// ParseComposeServices extracts (service, image) pairs from docker-compose.yml / compose.yml content
// with zero external YAML dependencies, supporting YAML anchors, comments, single/double quotes, and .env interpolation.
func ParseComposeServices(yamlContent string, env map[string]string) []ComposeServiceImage {
	lines := strings.Split(strings.ReplaceAll(yamlContent, "\r\n", "\n"), "\n")

	inServices := false
	servicesIndent := -1
	currentService := ""
	serviceIndent := -1
	inServiceProps := false

	var out []ComposeServiceImage
	seenService := make(map[string]int)

	for _, rawLine := range lines {
		trimmedRight := strings.TrimRight(rawLine, " \t\r")
		if trimmedRight == "" {
			continue
		}
		indent, content := countIndent(trimmedRight)
		if content == "" || strings.HasPrefix(content, "#") || content == "---" || content == "..." {
			continue
		}

		// Leaving `services:` block if indent returns to <= servicesIndent
		if inServices && indent <= servicesIndent {
			inServices = false
			currentService = ""
			serviceIndent = -1
			inServiceProps = false
		}

		if !inServices {
			key, rest, hasColon := splitYAMLKeyVal(content)
			if hasColon && key == "services" && isEmptyOrAnchorComment(rest) {
				inServices = true
				servicesIndent = indent
				currentService = ""
				serviceIndent = -1
			}
			continue
		}

		// Inside `services:` block
		if serviceIndent < 0 {
			// First child under services: defines the service indentation level
			key, rest, hasColon := splitYAMLKeyVal(content)
			if hasColon && key != "" && !strings.HasPrefix(key, "-") && isEmptyOrAnchorComment(rest) {
				serviceIndent = indent
				currentService = key
				inServiceProps = true
			}
			continue
		}

		if indent == serviceIndent {
			key, rest, hasColon := splitYAMLKeyVal(content)
			if hasColon && key != "" && !strings.HasPrefix(key, "-") && isEmptyOrAnchorComment(rest) {
				currentService = key
				inServiceProps = true
			} else {
				currentService = ""
				inServiceProps = false
			}
			continue
		}

		if inServiceProps && currentService != "" && indent > serviceIndent {
			// Direct or merged property under currentService; take top-level `image:` of the service
			// (avoiding nested `build:` or `labels:` sub-keys if deeper than first property indent,
			// though `image:` in compose only validly appears on the service mapping itself).
			key, rest, hasColon := splitYAMLKeyVal(content)
			if hasColon && key == "image" {
				img := stripInlineCommentAndUnquote(rest)
				img = strings.TrimSpace(InterpolateComposeEnv(img, env))
				if img != "" {
					if idx, exists := seenService[currentService]; exists {
						out[idx].Image = img
					} else {
						seenService[currentService] = len(out)
						out = append(out, ComposeServiceImage{
							Service: currentService,
							Image:   img,
						})
					}
				}
			}
		}
	}

	return out
}

func countIndent(line string) (int, string) {
	n := 0
	for i := 0; i < len(line); i++ {
		switch line[i] {
		case ' ':
			n++
		case '\t':
			n += 2
		default:
			return n, line[i:]
		}
	}
	return n, ""
}

func splitYAMLKeyVal(content string) (key, val string, ok bool) {
	if len(content) == 0 {
		return "", "", false
	}
	if content[0] == '"' || content[0] == '\'' {
		quote := content[0]
		for i := 1; i < len(content); i++ {
			if content[i] == '\\' && quote == '"' {
				i++
				continue
			}
			if content[i] == quote {
				rest := strings.TrimSpace(content[i+1:])
				if strings.HasPrefix(rest, ":") {
					return content[1:i], strings.TrimSpace(rest[1:]), true
				}
				return "", "", false
			}
		}
		return "", "", false
	}
	idx := strings.IndexByte(content, ':')
	if idx <= 0 {
		return "", "", false
	}
	// In YAML, ':' must be at end of line or followed by whitespace
	if idx+1 < len(content) && content[idx+1] != ' ' && content[idx+1] != '\t' {
		return "", "", false
	}
	k := strings.TrimSpace(content[:idx])
	v := strings.TrimSpace(content[idx+1:])
	return k, v, true
}

func isEmptyOrAnchorComment(rest string) bool {
	rest = strings.TrimSpace(rest)
	if rest == "" || strings.HasPrefix(rest, "#") || strings.HasPrefix(rest, "&") || strings.HasPrefix(rest, "<<") {
		return true
	}
	return false
}

func stripInlineCommentAndUnquote(raw string) string {
	s := strings.TrimSpace(raw)
	if s == "" {
		return ""
	}
	// Strip YAML anchor prefix like `&img_ref nginx:latest` if present
	if strings.HasPrefix(s, "&") {
		if sp := strings.IndexAny(s, " \t"); sp > 0 {
			s = strings.TrimSpace(s[sp+1:])
		}
	}
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') {
		quote := s[0]
		var sb strings.Builder
		for i := 1; i < len(s); i++ {
			if quote == '"' && s[i] == '\\' && i+1 < len(s) {
				i++
				sb.WriteByte(s[i])
				continue
			}
			if quote == '\'' && s[i] == '\'' && i+1 < len(s) && s[i+1] == '\'' {
				sb.WriteByte('\'')
				i++
				continue
			}
			if s[i] == quote {
				return sb.String()
			}
			sb.WriteByte(s[i])
		}
		return sb.String()
	}

	// Unquoted: strip trailing ` # comment` (preceded by whitespace)
	for i := 0; i < len(s); i++ {
		if s[i] == '#' && (i == 0 || s[i-1] == ' ' || s[i-1] == '\t') {
			s = strings.TrimSpace(s[:i])
			break
		}
	}
	return s
}

// NormalizeImageRef parses any Docker / OCI image reference into:
//   - registry: registry API host (e.g. "registry-1.docker.io", "ghcr.io", "lscr.io")
//   - repo: repository path (e.g. "library/nginx", "jc21/nginx-proxy-manager", "linuxserver/emby")
//   - tag: image tag (defaults to "latest" when neither tag nor digest is specified, or empty if digest-only)
//   - explicitDigest: pinned "@sha256:..." digest if present in raw
//   - canonicalTag: human/docker RepoTag suitable for `docker load` manifest.json (e.g. "nginx:latest",
//     "jc21/nginx-proxy-manager:latest", "ghcr.io/owner/app:v1", "lscr.io/linuxserver/emby:latest")
func NormalizeImageRef(raw string) (registry, repo, tag, explicitDigest, canonicalTag string) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", "", "", "", ""
	}

	if atIdx := strings.IndexByte(s, '@'); atIdx >= 0 {
		explicitDigest = strings.TrimSpace(s[atIdx+1:])
		s = strings.TrimSpace(s[:atIdx])
	}

	// Split tag from the final path component (after the last '/'), so registry host:port colons are preserved.
	lastSlash := strings.LastIndexByte(s, '/')
	lastColon := strings.LastIndexByte(s, ':')
	if lastColon > lastSlash {
		tag = strings.TrimSpace(s[lastColon+1:])
		s = strings.TrimSpace(s[:lastColon])
	} else if explicitDigest == "" {
		tag = "latest"
	}

	var hostPart, pathPart string
	firstSlash := strings.IndexByte(s, '/')
	if firstSlash < 0 {
		hostPart = ""
		pathPart = s
	} else {
		candidate := s[:firstSlash]
		if strings.ContainsAny(candidate, ".:") || candidate == "localhost" {
			hostPart = candidate
			pathPart = s[firstSlash+1:]
		} else {
			hostPart = ""
			pathPart = s
		}
	}

	isDockerHub := false
	switch strings.ToLower(hostPart) {
	case "", "docker.io", "index.docker.io", "registry-1.docker.io":
		registry = "registry-1.docker.io"
		isDockerHub = true
	default:
		registry = hostPart
	}

	if isDockerHub {
		if !strings.Contains(pathPart, "/") {
			repo = "library/" + pathPart
		} else {
			repo = pathPart
		}
		shortRepo := strings.TrimPrefix(repo, "library/")
		effTag := tag
		if effTag == "" {
			effTag = "latest"
		}
		canonicalTag = shortRepo + ":" + effTag
	} else {
		repo = pathPart
		effTag := tag
		if effTag == "" {
			effTag = "latest"
		}
		canonicalTag = registry + "/" + repo + ":" + effTag
	}

	return registry, repo, tag, explicitDigest, canonicalTag
}
