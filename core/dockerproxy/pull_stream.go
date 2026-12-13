package dockerproxy

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/yellowdking/1001SSH/core/models"
	"github.com/yellowdking/1001SSH/core/netproxy"
)

type dockerSaveManifestItem struct {
	Config   string   `json:"Config"`
	RepoTags []string `json:"RepoTags"`
	Layers   []string `json:"Layers"`
}

func queryServerDockerPlatform(ctx context.Context, exec SessionExecutor, sessionID string) (string, string, string, error) {
	cmd := `if docker info --format '{{.OSType}}|{{.Architecture}}|{{.Variant}}' 2>/dev/null; then :; elif docker info --format '{{.OSType}}|{{.Architecture}}' 2>/dev/null; then :; elif command -v sudo >/dev/null 2>&1; then sudo -n docker info --format '{{.OSType}}|{{.Architecture}}|{{.Variant}}' 2>/dev/null || sudo -n docker info --format '{{.OSType}}|{{.Architecture}}'; else exit 1; fi`
	out, err := exec.ExecOnSession(ctx, sessionID, cmd, nil, 15*time.Second)
	if err != nil {
		return "", "", "", fmt.Errorf("查询服务器 Docker 架构失败: %w", err)
	}
	line := strings.TrimSpace(strings.Split(strings.ReplaceAll(string(out), "\r\n", "\n"), "\n")[0])
	if line == "" {
		return "linux", "amd64", "", nil
	}
	osName, arch, variant := parseDockerInfoLine(line)
	return osName, arch, variant, nil
}

// PullAndLoadImageViaProxy pulls a single OCI / Docker V2 image via the local App Proxy (using temp files in os.TempDir()
// so RAM stays <8 MB even on iOS), decompresses gzip layers into universal `docker load` tar format, and streams the tar
// directly into `docker load` on the remote SSH server.
func PullAndLoadImageViaProxy(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	imageRef string,
	proxyCfg models.ProxyConfig,
	onProgress func(stage string, percent int, msg string),
) error {
	if exec == nil {
		return errors.New("SSH 会话执行器未就绪")
	}
	imageRef = strings.TrimSpace(imageRef)
	if imageRef == "" {
		return errors.New("镜像名称不能为空")
	}

	emit := func(stage string, pct int, msg string) {
		if onProgress != nil {
			onProgress(stage, pct, msg)
		}
	}

	emit("inspect", 2, "查询服务器架构...")
	targetOS, targetArch, targetVariant, err := queryServerDockerPlatform(ctx, exec, sessionID)
	if err != nil {
		return err
	}

	return pullAndLoadResolvedPlatform(ctx, exec, sessionID, imageRef, targetOS, targetArch, targetVariant, proxyCfg, emit)
}

func pullAndLoadResolvedPlatform(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	imageRef string,
	targetOS string,
	targetArch string,
	targetVariant string,
	proxyCfg models.ProxyConfig,
	emit func(stage string, percent int, msg string),
) error {
	client := netproxy.NewHTTPClient(proxyCfg, 0)
	regClient := NewRegistryClient(client)

	emit("pull", 5, "解析镜像清单...")
	resolved, err := regClient.ResolveImage(ctx, imageRef, targetOS, targetArch, targetVariant)
	if err != nil {
		return err
	}

	workDir, err := os.MkdirTemp(os.TempDir(), "gssh-oci-*")
	if err != nil {
		return fmt.Errorf("创建临时目录失败: %w", err)
	}
	defer os.RemoveAll(workDir)

	// 1. Download & verify config JSON blob
	configHex := strings.TrimPrefix(resolved.ConfigDigest, "sha256:")
	configFileName := configHex + ".json"
	configLocalPath := filepath.Join(workDir, configFileName)
	if err := downloadAndVerifyRawBlob(ctx, regClient, resolved.Registry, resolved.Repo, resolved.ConfigDigest, configLocalPath, nil); err != nil {
		return fmt.Errorf("下载镜像配置失败: %w", err)
	}

	var totalCompressed int64
	for _, layer := range resolved.Layers {
		if layer.Size > 0 {
			totalCompressed += layer.Size
		}
	}

	// 2. Download compressed layers, verify SHA-256 on compressed stream, and decompress gzip on the fly into <idx>/layer.tar!
	layerRelPaths := make([]string, len(resolved.Layers))
	layerLocalPaths := make([]string, len(resolved.Layers))
	layerSizes := make([]int64, len(resolved.Layers))
	var downloadedCompressed int64
	lastPct := 5

	for idx, layer := range resolved.Layers {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		relName := strconv.Itoa(idx) + "/layer.tar"
		localLayerPath := filepath.Join(workDir, strconv.Itoa(idx), "layer.tar")
		if err := os.MkdirAll(filepath.Dir(localLayerPath), 0o700); err != nil {
			return err
		}

		baseDownloaded := downloadedCompressed
		size, dlErr := downloadDecompressAndVerifyLayer(
			ctx,
			regClient,
			resolved.Registry,
			resolved.Repo,
			layer,
			localLayerPath,
			func(bytesRead int64) {
				cur := baseDownloaded + bytesRead
				pct := 10
				if totalCompressed > 0 {
					pct = 8 + int((cur*57)/totalCompressed) // 8% -> 65%
				} else if len(resolved.Layers) > 0 {
					pct = 8 + ((idx+1)*57)/len(resolved.Layers)
				}
				if pct > 65 {
					pct = 65
				}
				if pct > lastPct {
					lastPct = pct
					emit("pull", pct, fmt.Sprintf("拉取镜像 %d%%", pct))
				}
			},
		)
		if dlErr != nil {
			return fmt.Errorf("拉取镜像层 (%d/%d) 失败: %w", idx+1, len(resolved.Layers), dlErr)
		}
		if layer.Size > 0 {
			downloadedCompressed += layer.Size
		}
		layerRelPaths[idx] = relName
		layerLocalPaths[idx] = localLayerPath
		layerSizes[idx] = size
	}

	emit("transfer", 68, "传输至服务器...")

	// Build manifest.json
	repoTags := []string{resolved.CanonicalTag}
	// If user passed an explicit non-canonical tag without @digest (e.g. docker.io/nginx:1.27), include canonicalTag (already normalized).
	manifestItems := []dockerSaveManifestItem{
		{
			Config:   configFileName,
			RepoTags: repoTags,
			Layers:   layerRelPaths,
		},
	}
	manifestBytes, err := json.Marshal(manifestItems)
	if err != nil {
		return err
	}

	configInfo, err := os.Stat(configLocalPath)
	if err != nil {
		return err
	}

	var totalTarPayload int64 = configInfo.Size() + int64(len(manifestBytes))
	for _, sz := range layerSizes {
		totalTarPayload += sz
	}

	// 3. Stream universal `docker save` tar archive via io.Pipe() directly into remote `docker load`!
	pr, pw := io.Pipe()
	writerErrCh := make(chan error, 1)

	go func() {
		tw := tar.NewWriter(pw)
		now := time.Now().UTC()
		var sentBytes int64
		lastSendPct := 68
		buf := make([]byte, 64*1024)

		writeFileToTar := func(tarName, diskPath string, fileSize int64) error {
			f, oErr := os.Open(diskPath)
			if oErr != nil {
				return oErr
			}
			defer f.Close()

			hdr := &tar.Header{
				Name:    tarName,
				Mode:    0o644,
				Size:    fileSize,
				ModTime: now,
			}
			if hErr := tw.WriteHeader(hdr); hErr != nil {
				return hErr
			}
			var written int64
			for {
				n, rErr := f.Read(buf)
				if n > 0 {
					wn, wErr := tw.Write(buf[:n])
					written += int64(wn)
					sentBytes += int64(wn)
					if wErr != nil {
						return wErr
					}
					if totalTarPayload > 0 {
						pct := 68 + int((sentBytes*27)/totalTarPayload) // 68% -> 95%
						if pct > 95 {
							pct = 95
						}
						if pct > lastSendPct {
							lastSendPct = pct
							emit("transfer", pct, "传输至服务器...")
						}
					}
				}
				if rErr == io.EOF {
					break
				}
				if rErr != nil {
					return rErr
				}
			}
			if written != fileSize {
				return fmt.Errorf("tar entry %s size mismatch (%d != %d)", tarName, written, fileSize)
			}
			return nil
		}

		if wErr := writeFileToTar(configFileName, configLocalPath, configInfo.Size()); wErr != nil {
			_ = pw.CloseWithError(wErr)
			writerErrCh <- wErr
			return
		}

		for i := range layerRelPaths {
			dirHdr := &tar.Header{
				Name:     strconv.Itoa(i) + "/",
				Mode:     0o755,
				Typeflag: tar.TypeDir,
				ModTime:  now,
			}
			if hErr := tw.WriteHeader(dirHdr); hErr != nil {
				_ = pw.CloseWithError(hErr)
				writerErrCh <- hErr
				return
			}
			if wErr := writeFileToTar(layerRelPaths[i], layerLocalPaths[i], layerSizes[i]); wErr != nil {
				_ = pw.CloseWithError(wErr)
				writerErrCh <- wErr
				return
			}
			// Remove each temp layer.tar as soon as it has been streamed to minimize peak disk footprint too!
			_ = os.Remove(layerLocalPaths[i])
		}

		mHdr := &tar.Header{
			Name:    "manifest.json",
			Mode:    0o644,
			Size:    int64(len(manifestBytes)),
			ModTime: now,
		}
		if hErr := tw.WriteHeader(mHdr); hErr != nil {
			_ = pw.CloseWithError(hErr)
			writerErrCh <- hErr
			return
		}
		if _, wErr := tw.Write(manifestBytes); wErr != nil {
			_ = pw.CloseWithError(wErr)
			writerErrCh <- wErr
			return
		}

		if cErr := tw.Close(); cErr != nil {
			_ = pw.CloseWithError(cErr)
			writerErrCh <- cErr
			return
		}
		_ = pw.Close()
		writerErrCh <- nil
	}()

	loadCmd := `if docker info >/dev/null 2>&1; then docker load; elif command -v sudo >/dev/null 2>&1; then sudo -n docker load; else docker load; fi`
	loadOut, loadErr := exec.ExecOnSession(ctx, sessionID, loadCmd, pr, 30*time.Minute)
	_ = pr.Close()
	streamErr := <-writerErrCh

	if loadErr != nil {
		msg := strings.TrimSpace(string(loadOut))
		if msg != "" {
			return fmt.Errorf("服务器导入镜像失败: %s (%w)", msg, loadErr)
		}
		return fmt.Errorf("服务器导入镜像失败: %w", loadErr)
	}
	if streamErr != nil {
		return fmt.Errorf("传输镜像流失败: %w", streamErr)
	}

	emit("loaded", 96, "镜像已导入")
	return nil
}

func downloadAndVerifyRawBlob(
	ctx context.Context,
	rc *RegistryClient,
	registry string,
	repo string,
	expectedDigest string,
	destPath string,
	onBytes func(int64),
) error {
	body, _, err := rc.OpenBlob(ctx, registry, repo, expectedDigest)
	if err != nil {
		return err
	}
	defer body.Close()

	f, err := os.Create(destPath)
	if err != nil {
		return err
	}
	defer f.Close()

	hasher := sha256.New()
	buf := make([]byte, 32*1024)
	var total int64
	for {
		n, rErr := body.Read(buf)
		if n > 0 {
			total += int64(n)
			_, _ = hasher.Write(buf[:n])
			if _, wErr := f.Write(buf[:n]); wErr != nil {
				return wErr
			}
			if onBytes != nil {
				onBytes(total)
			}
		}
		if rErr == io.EOF {
			break
		}
		if rErr != nil {
			return rErr
		}
	}

	if strings.HasPrefix(expectedDigest, "sha256:") {
		got := "sha256:" + hex.EncodeToString(hasher.Sum(nil))
		if !strings.EqualFold(got, expectedDigest) {
			return fmt.Errorf("校验不匹配 (预期 %s, 实际 %s)", expectedDigest, got)
		}
	}
	return nil
}

type countingHashReader struct {
	r       io.Reader
	hasher  io.Writer
	readCnt int64
	onBytes func(int64)
}

func (c *countingHashReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if n > 0 {
		c.readCnt += int64(n)
		_, _ = c.hasher.Write(p[:n])
		if c.onBytes != nil {
			c.onBytes(c.readCnt)
		}
	}
	return n, err
}

func downloadDecompressAndVerifyLayer(
	ctx context.Context,
	rc *RegistryClient,
	registry string,
	repo string,
	desc OCIDescriptor,
	destTarPath string,
	onCompressedBytes func(int64),
) (int64, error) {
	body, _, err := rc.OpenBlob(ctx, registry, repo, desc.Digest)
	if err != nil {
		return 0, err
	}
	defer body.Close()

	hasher := sha256.New()
	cr := &countingHashReader{
		r:       body,
		hasher:  hasher,
		onBytes: onCompressedBytes,
	}

	outFile, err := os.Create(destTarPath)
	if err != nil {
		return 0, err
	}
	defer outFile.Close()

	mt := strings.ToLower(strings.TrimSpace(desc.MediaType))
	isUncompressedTar := strings.HasSuffix(mt, ".tar") && !strings.Contains(mt, "gzip") && !strings.Contains(mt, "zstd")

	// Peek magic bytes (0x1f, 0x8b = gzip) so both explicit +gzip mediaTypes and generic application/octet-stream gzip blobs work!
	var magic [2]byte
	nMagic, mErr := io.ReadFull(cr, magic[:])
	if mErr != nil && !errors.Is(mErr, io.EOF) && !errors.Is(mErr, io.ErrUnexpectedEOF) {
		return 0, mErr
	}
	combined := io.MultiReader(strings.NewReader(string(magic[:nMagic])), cr)

	var uncompressedBytes int64
	buf := make([]byte, 64*1024)

	if !isUncompressedTar && nMagic == 2 && magic[0] == 0x1f && magic[1] == 0x8b {
		gzr, gErr := gzip.NewReader(combined)
		if gErr != nil {
			return 0, fmt.Errorf("解压 gzip 镜像层失败: %w", gErr)
		}
		w, cErr := io.CopyBuffer(outFile, gzr, buf)
		closeErr := gzr.Close()
		if cErr != nil {
			return 0, cErr
		}
		if closeErr != nil {
			return 0, closeErr
		}
		uncompressedBytes = w
		// Drain any trailing gzip padding bytes so SHA-256 covers the full HTTP stream
		_, _ = io.CopyBuffer(io.Discard, cr, buf)
	} else {
		w, cErr := io.CopyBuffer(outFile, combined, buf)
		if cErr != nil {
			return 0, cErr
		}
		uncompressedBytes = w
	}

	if strings.HasPrefix(desc.Digest, "sha256:") {
		got := "sha256:" + hex.EncodeToString(hasher.Sum(nil))
		if !strings.EqualFold(got, desc.Digest) {
			return 0, fmt.Errorf("镜像层 SHA-256 校验失败 (预期 %s, 实际 %s)", desc.Digest, got)
		}
	}
	return uncompressedBytes, nil
}

// RunComposeUpdate updates a Docker Compose project in dir either directly on the remote server ("direct")
// or by pulling updated images through the local App Proxy and streaming them into remote `docker load` ("proxy")
// followed by recreating containers without server-side registry pulls.
func RunComposeUpdate(
	ctx context.Context,
	exec SessionExecutor,
	sessionID string,
	dir string,
	mode string,
	images []string,
	proxyCfg models.ProxyConfig,
	onProgress func(models.ComposeUpdateProgressEvent),
) error {
	if exec == nil {
		return errors.New("SSH 会话执行器未就绪")
	}
	cleanDir := path.Clean(strings.ReplaceAll(strings.TrimSpace(dir), "\\", "/"))
	if cleanDir == "" || cleanDir == "." {
		return errors.New("Compose 目录不能为空")
	}
	mode = strings.ToLower(strings.TrimSpace(mode))
	if mode != "proxy" {
		mode = "direct"
	}

	emit := func(stage string, pct int, msg string, done bool, errStr, warnStr string) {
		if onProgress != nil {
			onProgress(models.ComposeUpdateProgressEvent{
				SessionID: sessionID,
				Dir:       cleanDir,
				Mode:      mode,
				Stage:     stage,
				Percent:   pct,
				Message:   msg,
				Done:      done,
				Error:     errStr,
				Warning:   warnStr,
			})
		}
	}

	qDir := shellQuote(cleanDir)

	if mode == "direct" {
		targetImages := deduplicateStrings(images)
		if len(targetImages) == 0 {
			targetImages, _ = discoverComposeProjectImages(ctx, exec, sessionID, cleanDir)
		}
		emit("pull", 15, "正在拉取更新...", false, "", "")
		sudoDirectV2 := shellQuote(fmt.Sprintf("cd %s && (docker compose pull --ignore-buildable || docker compose pull) && docker compose up -d", qDir))
		sudoDirectV1 := shellQuote(fmt.Sprintf("cd %s && docker-compose pull && docker-compose up -d", qDir))
		directCmd := fmt.Sprintf(
			`cd %s && if docker info >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then (docker compose pull --ignore-buildable || docker compose pull) && docker compose up -d; elif docker info >/dev/null 2>&1 && command -v docker-compose >/dev/null 2>&1; then docker-compose pull && docker-compose up -d; elif command -v sudo >/dev/null 2>&1; then if sudo -n docker compose version >/dev/null 2>&1; then sudo -n sh -c %s; else sudo -n sh -c %s; fi; else echo "未检测到 docker compose" >&2; exit 1; fi`,
			qDir, sudoDirectV2, sudoDirectV1,
		)
		if out, err := exec.ExecOnSession(ctx, sessionID, directCmd, nil, 20*time.Minute); err != nil {
			errMsg := strings.TrimSpace(string(out))
			if errMsg == "" {
				errMsg = err.Error()
			}
			emit("error", 0, "更新失败", true, errMsg, "")
			return fmt.Errorf("更新失败: %s", errMsg)
		}
		if len(targetImages) > 0 {
			emit("restart", 96, "同步更新同镜像容器...", false, "", "")
			if _, _, recErr := RecreateContainersForImages(ctx, exec, sessionID, targetImages, cleanDir); recErr != nil {
				emit("error", 0, "同步容器失败", true, recErr.Error(), "")
				return recErr
			}
		}
		warning := InspectPostUpdateHealth(ctx, exec, sessionID, []string{cleanDir}, targetImages)
		emit("done", 100, "更新完成", true, "", warning)
		return nil
	}

	// Proxy mode: if images list was omitted, read compose file & running containers in dir to discover service images.
	targetImages := deduplicateStrings(images)
	explicitImages := len(targetImages) > 0
	if !explicitImages {
		discovered, dErr := discoverComposeProjectImages(ctx, exec, sessionID, cleanDir)
		if dErr != nil {
			emit("error", 0, "读取配置失败", true, dErr.Error(), "")
			return dErr
		}
		targetImages = discovered
	}
	if len(targetImages) == 0 {
		err := errors.New("未找到需要更新的镜像")
		emit("error", 0, err.Error(), true, err.Error(), "")
		return err
	}

	targetOS, targetArch, targetVariant, err := queryServerDockerPlatform(ctx, exec, sessionID)
	if err != nil {
		emit("error", 0, "查询服务器架构失败", true, err.Error(), "")
		return err
	}

	imagesToPull := targetImages
	if !explicitImages {
		emit("inspect", 2, "检查镜像版本...", false, "", "")
		localMap, _ := inspectRemoteImagesBatch(ctx, exec, sessionID, targetImages)
		regClient := NewRegistryClient(netproxy.NewHTTPClient(proxyCfg, 30*time.Second))
		imagesToPull = make([]string, 0, len(targetImages))
		for _, imgRef := range targetImages {
			loc := localMap[imgRef]
			if loc.exists {
				if rem, rErr := regClient.ResolveImage(ctx, imgRef, targetOS, targetArch, targetVariant); rErr == nil && rem != nil {
					_, _, _ = regClient.FetchImageConfigMeta(ctx, rem)
					if matched, _ := localMatchesRemote(loc, rem); matched {
						continue
					}
				}
			}
			imagesToPull = append(imagesToPull, imgRef)
		}
	}

	totalImgs := len(imagesToPull)
	for i, imgRef := range imagesToPull {
		baseSpan := (i * 88) / totalImgs
		spanWidth := 88 / totalImgs
		if spanWidth < 1 {
			spanWidth = 1
		}
		err := pullAndLoadResolvedPlatform(
			ctx,
			exec,
			sessionID,
			imgRef,
			targetOS,
			targetArch,
			targetVariant,
			proxyCfg,
			func(stage string, subPct int, msg string) {
				overall := 2 + baseSpan + (subPct*spanWidth)/100
				if overall > 90 {
					overall = 90
				}
				if stage == "pull" {
					msg = fmt.Sprintf("拉取镜像 %d%%", overall)
				}
				emit(stage, overall, msg, false, "", "")
			},
		)
		if err != nil {
			emit("error", 0, "镜像传输失败", true, err.Error(), "")
			return err
		}
	}

	emit("restart", 94, "重启容器...", false, "", "")
	sudoUpV2 := shellQuote(fmt.Sprintf("cd %s && (docker compose up -d --pull never || docker compose up -d --no-build)", qDir))
	sudoUpV1 := shellQuote(fmt.Sprintf("cd %s && docker-compose up -d --no-build", qDir))
	upCmd := fmt.Sprintf(
		`cd %s && if docker info >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then docker compose up -d --pull never || docker compose up -d --no-build; elif docker info >/dev/null 2>&1 && command -v docker-compose >/dev/null 2>&1; then docker-compose up -d --no-build; elif command -v sudo >/dev/null 2>&1; then if sudo -n docker compose version >/dev/null 2>&1; then sudo -n sh -c %s; else sudo -n sh -c %s; fi; else echo "未检测到 docker compose" >&2; exit 1; fi`,
		qDir, sudoUpV2, sudoUpV1,
	)
	if out, err := exec.ExecOnSession(ctx, sessionID, upCmd, nil, 10*time.Minute); err != nil {
		errMsg := strings.TrimSpace(string(out))
		if errMsg == "" {
			errMsg = err.Error()
		}
		emit("error", 0, "重启容器失败", true, errMsg, "")
		return fmt.Errorf("重启容器失败: %s", errMsg)
	}

	emit("restart", 97, "同步更新同镜像容器...", false, "", "")
	if _, _, recErr := RecreateContainersForImages(ctx, exec, sessionID, targetImages, cleanDir); recErr != nil {
		emit("error", 0, "同步容器失败", true, recErr.Error(), "")
		return recErr
	}

	warning := InspectPostUpdateHealth(ctx, exec, sessionID, []string{cleanDir}, targetImages)
	emit("done", 100, "更新完成", true, "", warning)
	return nil
}

func discoverComposeProjectImages(ctx context.Context, exec SessionExecutor, sessionID, cleanDir string) ([]string, error) {
	discovered, dErr := discoverComposeImagesInDir(ctx, exec, sessionID, cleanDir)
	merged := append([]string(nil), discovered...)
	if st, sErr := inspectServerDockerState(ctx, exec, sessionID); sErr == nil && st.available {
		for _, c := range st.containers {
			cDir := strings.TrimSpace(c.composeDir)
			if cDir == "" {
				continue
			}
			normDir := path.Clean(strings.ReplaceAll(cDir, "\\", "/"))
			if normDir == cleanDir && !isRawImageRef(c.configImage) && strings.TrimSpace(c.configImage) != "" {
				merged = append(merged, c.configImage)
			}
		}
	}
	unique := deduplicateStrings(merged)
	if len(unique) == 0 && dErr != nil {
		return nil, dErr
	}
	return unique, nil
}

func discoverComposeImagesInDir(ctx context.Context, exec SessionExecutor, sessionID, cleanDir string) ([]string, error) {
	script := buildReadComposeAndPlatformScript(cleanDir, "")
	rawOut, err := exec.ExecOnSession(ctx, sessionID, script, nil, 15*time.Second)
	if err != nil {
		return nil, err
	}
	outText := strings.ReplaceAll(string(rawOut), "\r\n", "\n")
	yamlBody := extractSection(outText, "__GSSH_COMPOSE_YAML_START__", "__GSSH_COMPOSE_YAML_END__")
	envBody := extractSection(outText, "__GSSH_COMPOSE_ENV_START__", "__GSSH_COMPOSE_ENV_END__")
	svcs := ParseComposeServices(yamlBody, ParseDotEnv(envBody))
	imgs := make([]string, 0, len(svcs))
	for _, s := range svcs {
		imgs = append(imgs, s.Image)
	}
	return deduplicateStrings(imgs), nil
}

func deduplicateStrings(in []string) []string {
	var out []string
	seen := make(map[string]bool, len(in))
	for _, s := range in {
		s = strings.TrimSpace(s)
		if s == "" || seen[s] {
			continue
		}
		seen[s] = true
		out = append(out, s)
	}
	return out
}
