package autocomplete

import "strings"

type SubcmdSpec struct {
	Token, Desc string
	AppendSpace bool
}

func parseTree(raw string) map[string][]SubcmdSpec {
	m := make(map[string][]SubcmdSpec, 48)
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			m[k] = parseSpecs(v)
		}
	}
	m["apt-get"], m["yum"] = m["apt"], m["dnf"]
	if m["podman"] == nil {
		m["podman"] = m["docker"]
	}
	if m["podman compose"] == nil {
		m["podman compose"] = m["docker compose"]
	}
	return m
}

var (
	FileCentricCommands = wordSet("cd ls ll la dir cat less more head tail nano vi vim nvim bat code rm cp mv ln touch mkdir rmdir chmod chown unzip zip tar gunzip 7z gzip zcat sh bash zsh source . python python3 pip node go grep rg stat file du wc scp rsync diff sed awk find tree pushd realpath jq sha256sum md5sum openssl")
	DirOnlyCommands     = wordSet("cd rmdir pushd tree")
	SubcmdRoots         = wordSet("docker podman systemctl journalctl apt apt-get apk dnf yum git kubectl pm2 tmux nginx caddy ufw firewall-cmd setip tailscale fail2ban-client rclone helm crontab openssl ss ip curl df ps kill free")
	// subcmdFilePaths maps normalized command+subcommand paths that accept local file/directory arguments directly.
	subcmdFilePaths = wordSetSlice(
		"git add",
		"git diff",
		"git checkout",
		"git rm",
		"git restore",
		"docker cp",
		"docker build",
		"docker load",
		"docker save",
		"podman cp",
		"podman build",
		"pm2 start",
		"caddy fmt",
		"caddy validate",
		"rclone copy",
		"rclone sync",
		"helm install",
		"helm upgrade",
		"helm template",
		"openssl x509",
		"openssl req",
		"openssl enc",
	)
	// dockerContainerCmdPaths maps normalized docker/podman subcommand paths that accept live container names.
	dockerContainerCmdPaths = wordSetSlice(
		"docker logs",
		"docker exec",
		"docker restart",
		"docker stop",
		"docker start",
		"docker inspect",
		"docker rm",
		"docker kill",
		"docker top",
		"docker stats",
		"podman logs",
		"podman exec",
		"podman restart",
		"podman stop",
		"podman start",
		"podman inspect",
		"podman rm",
		"podman kill",
		"podman top",
	)
	// dockerImageCmdPaths maps normalized docker/podman subcommand paths that accept image names/tags.
	dockerImageCmdPaths = wordSetSlice(
		"docker rmi",
		"docker run",
		"docker pull",
		"docker push",
		"docker tag",
		"docker save",
		"docker history",
		"podman rmi",
		"podman run",
		"podman pull",
		"podman push",
		"podman tag",
	)
	// dockerComposeServiceCmdPaths maps normalized docker/podman compose subcommand paths that accept compose service names.
	dockerComposeServiceCmdPaths = wordSetSlice(
		"docker compose logs",
		"docker compose restart",
		"docker compose up",
		"docker compose stop",
		"docker compose start",
		"docker compose build",
		"docker compose pull",
		"docker compose exec",
		"docker compose rm",
		"podman compose logs",
		"podman compose restart",
		"podman compose up",
		"podman compose stop",
		"podman compose start",
		"podman compose exec",
	)
	// systemdServiceCmdPaths maps systemctl subcommands that accept systemd service names.
	systemdServiceCmdPaths = wordSetSlice(
		"systemctl status",
		"systemctl restart",
		"systemctl reload",
		"systemctl start",
		"systemctl stop",
		"systemctl enable",
		"systemctl disable",
		"systemctl mask",
		"systemctl unmask",
		"systemctl is-active",
		"systemctl is-enabled",
		"systemctl cat",
		"systemctl edit",
	)
	// gitBranchCmdPaths maps git subcommands that accept branch/ref names.
	gitBranchCmdPaths = wordSetSlice(
		"git checkout",
		"git switch",
		"git merge",
		"git rebase",
		"git branch",
		"git log",
		"git reset",
		"git cherry-pick",
	)
	// cmdFileFlags maps command/subcommand paths to case-sensitive flags that expect a file/dir path argument.
	cmdFileFlags = map[string]map[string]bool{
		"docker compose": wordSet("-f --file --env-file --project-directory"),
		"docker build":   wordSet("-f --file"),
		"docker":         wordSet("--config"),
		"docker load":    wordSet("-i --input"),
		"docker save":    wordSet("-o --output"),
		"podman compose": wordSet("-f --file --env-file"),
		"kubectl":        wordSet("-f --filename --kubeconfig"),
		"helm":           wordSet("-f --values --kubeconfig"),
		"curl":           wordSet("-o --output -K --config -T --upload-file --cacert --cert --key"),
		"tar":            wordSet("-f --file -C -T -X"),
		"nginx":          wordSet("-c"),
		"caddy":          wordSet("--config -c --envfile"),
		"openssl":        wordSet("-in -out -key -cert -CA -CAkey -config"),
		"rclone":         wordSet("--config --exclude-from --files-from"),
		"grep":           wordSet("-f --file"),
		"sed":            wordSet("-f --file"),
		"awk":            wordSet("-f --file"),
		"make":           wordSet("-f --file -C"),
		"ssh":            wordSet("-i -F -E"),
		"scp":            wordSet("-i -F"),
		"sftp":           wordSet("-i -F -b"),
		"tmux":           wordSet("-f"),
		"journalctl":     wordSet("--file --directory -D"),
		"go":             wordSet("-o"),
		"rsync":          wordSet("--files-from --exclude-from"),
		"git":            wordSet("-C --git-dir --work-tree"),
	}
	// cmdValueFlags maps command/subcommand paths to case-sensitive non-file flags that consume a following value argument.
	cmdValueFlags = map[string]map[string]bool{
		"docker":              wordSet("-H --host --context -l --log-level"),
		"docker compose":      wordSet("-p --project-name --profile"),
		"docker logs":         wordSet("--tail --since --until -n"),
		"docker compose logs": wordSet("--tail --since --until -n"),
		"docker ps":           wordSet("--format --filter -n --last"),
		"docker build":        wordSet("-t --tag --target --build-arg --platform"),
		"docker exec":         wordSet("-u --user -w --workdir -e --env"),
		"docker run":          wordSet("--name -p --publish -v --volume -e --env --network --restart -w --workdir -u --user --entrypoint"),
		"podman logs":         wordSet("--tail --since --until -n"),
		"podman exec":         wordSet("-u --user -w --workdir -e --env"),
		"kubectl":             wordSet("-n --namespace -o --output -l --selector --context -c --container --tail --since"),
		"helm":                wordSet("-n --namespace --version --set --set-string"),
		"journalctl":          wordSet("-u --unit -n --lines --since --until -p --priority -o --output -g --grep"),
		"curl":                wordSet("-X --request -H --header -d --data --data-raw --data-binary -u --user -A --user-agent -e --referer -b --cookie -c --cookie-jar -m --max-time --connect-timeout -x --proxy"),
		"grep":                wordSet("-e --regexp -m --max-count -A -B -C"),
		"find":                wordSet("-name -iname -path -type -maxdepth -mindepth -mtime -size -user -group -perm"),
		"tmux":                wordSet("-s -t -c -L -S"),
		"nginx":               wordSet("-s -p -g"),
		"git":                 wordSet("-c -m -b -n"),
		"pm2":                 wordSet("--lines --name -n -i"),
		"free":                wordSet("-s -c"),
		"ssh":                 wordSet("-p -l -o -J -L -R -D -W -b -c"),
		"scp":                 wordSet("-P -o -J -c -l"),
		"setip pf":            wordSet("--proto --tport --label --geoip"),
		"setip pause":         wordSet("--minutes"),
		"crontab":             wordSet("-u"),
	}
	// cmdBoolFlagOverrides disables an inherited root file/value flag on specific subcommands where it is boolean.
	cmdBoolFlagOverrides = map[string]map[string]bool{
		"docker logs":         wordSet("-f --follow"),
		"docker compose logs": wordSet("-f --follow"),
		"docker rm":           wordSet("-f --force"),
		"docker rmi":          wordSet("-f --force"),
		"podman logs":         wordSet("-f --follow"),
		"podman rm":           wordSet("-f --force"),
		"podman rmi":          wordSet("-f --force"),
		"kubectl logs":        wordSet("-f --follow"),
		"setip apply":         wordSet("-f --force"),
		"setip update":        wordSet("-f --force"),
		"setip fw":            wordSet("-f --force"),
		"setip pf":            wordSet("-f --force"),
		"setip npm":           wordSet("-f --force"),
	}

	RootCommandList = parseSpecs("docker :容器;systemctl :服务;journalctl :日志;setip :区域限制;git :Git;kubectl :K8s;apt :APT;apt-get :APT;apk :APK;dnf :DNF;yum :YUM;pm2 :PM2;tmux :终端;nginx :Nginx;caddy :Caddy;ufw :防火墙;free :内存;find :查找;firewall-cmd :防火墙;fail2ban-client :防爆破;podman :容器;tailscale :组网;rclone :云同步;helm :Helm;ss :端口;ip :网络;curl :HTTP;tar :归档;rsync :同步;chmod :权限;chown :属主;grep :搜索;jq :JSON;openssl :证书;ls :列表;cd :目录;df :磁盘;du :大小;ps :进程;cat :查看;tail :末尾;head :开头;less :分页;nano :编辑;vim :编辑;vi :编辑;rm :删除;cp :复制;mv :移动;mkdir :目录;more :分页;mount :挂载;scp :复制;ssh :SSH;sudo :提权;sed :替换;screen :会话;service :服务;stat :属性;su :切换;top:监控;htop:监控;touch :创建;time :计时;traceroute :路由;kill :终止;lsof :端口;ln :链接;lsblk :块设备;last :登录;ping :连通;pkill :杀进程;python3 :Py3;pip :Pip;pwd:路径;unzip :解压;uname :系统;uptime:负载;useradd :建用户;usermod :改用户;node :Node;npm :NPM;nohup :后台;nslookup :DNS;nc :连接;go :Go;make :构建;certbot :证书;crontab :定时;wget :下载;watch :监控;which :定位;whoami:用户;wc :计数;echo :输出;env :环境;export :变量;exit:退出;bash :Shell;btop:监控;bat :查看;zip :压缩;zcat :解压看;zsh :Shell;rg :搜索;reboot:重启;realpath :绝对路径;hostname:主机名;history:历史;xargs :参数;sha256sum :校验;md5sum :校验")

	// compoundRootL1 holds top L1 compound commands suggested for 2+ character 1st-token prefixes (or 1+ when folder context matches).
	compoundRootL1 = parseSpecs("systemctl status :服务状态;systemctl restart :重启服务;systemctl enable --now :开机自启;setip status:区域状态;setip fw add :添加区域规则;setip fw list:区域规则列表;setip apply --cache:缓存秒级生效;docker ps -a:全部容器;docker compose :容器编排;docker compose up -d:后台启动编排;docker compose logs -f --tail 100:编排实时日志;docker compose down:停止编排;docker logs -f --tail 100 :容器日志;docker exec -it :进入容器;git status:仓库状态;git checkout :切换分支;git pull --rebase:变基拉取;git log --oneline -20:提交日志;kubectl get pods -A:全部Pod;kubectl logs -f --tail=100 :Pod日志;kubectl apply -f :应用清单;tmux attach -t :接入会话;tmux ls:会话列表;ufw status:防火墙状态;ufw allow :放行端口;apt update && apt upgrade -y:刷新升级;apt install -y :安装软件;apk update && apk upgrade:刷新升级;nginx -t:校验语法;nginx -s reload:平滑重载;caddy reload:重载Caddy;caddy validate:校验Caddy;tailscale status:组网状态;fail2ban-client status:封禁状态;pm2 list:进程列表;pm2 logs --lines 100:实时日志;journalctl -xeu :服务错误日志;journalctl -u :服务日志")

	subcmdTree = parseTree(`
docker=ps -a:全部容器;compose :编排;logs -f --tail 100 :日志;ps:运行容器;exec -it :终端;images:镜像;restart :重启;stop :停止;start :启动;pull :拉取;rmi :删镜像;run -d :运行;stats:统计;rm -f :强删;inspect :详情;network ls:网络;volume ls:数据卷;system prune -af:清理;build -t :构建
docker compose=up -d:后台启动;down:停止;pull:拉取;logs -f --tail 100:日志;restart:重启;ps:状态;build:构建;exec :进容器;up -d --force-recreate:强制重建;pull && docker compose up -d:滚动更新
docker system=prune -af:清理;df:磁盘
docker network=ls:列表;inspect :详情
docker volume=ls:列表;prune:清理
systemctl=status :状态;restart :重启;reload :重载;start :启动;stop :停止;enable --now :自启;disable :禁启;daemon-reload:重载;list-units --failed:失败
journalctl=-u :服务日志;-xeu :服务错误;-xe --no-pager:错误;-f:跟踪;--since "1 hour ago":近1小时
setip=status:状态;fw :端口限制;pf :端口转发;npm :NPM地区组;apply --cache:缓存生效;apply:全量同步;update:更新IP库;test :测试IP;pause :应急暂停;resume :恢复规则;doctor:健康体检;npm-list:NPM清单;detect-npm:检测NPM;pf-refresh:刷新DNS;self-update:更新脚本;uninstall:卸载
setip fw=add :添加规则;list:规则列表;del :删除规则;toggle :开关规则
setip pf=add :添加转发;list:转发列表;del :删除转发;toggle :开关转发
setip npm=add :添加地区组;list:组列表;del :删除组;toggle :开关组;cf-realip :CF真实IP
setip pause=all:全部暂停;fw:暂停防火墙;pf:暂停转发
setip resume=all:全部恢复;fw:恢复防火墙;pf:恢复转发
apt=update:刷新;upgrade -y:升级;update && apt upgrade -y:刷新升级;install -y :安装;remove -y :卸载;autoremove -y:清依赖;search :搜索
apk=update:索引;upgrade:升级;update && apk upgrade:刷新升级;add --no-cache :安装;del :卸载;search :搜索;info:已装
dnf=update -y:更新;install -y :安装;remove -y :卸载;search :搜索
git=status:状态;pull --rebase:变基拉取;push:推送;log --oneline -20:日志;diff:变更;checkout :切分支;switch :切分支;merge :合并;rebase :变基;branch -a:分支;add .:暂存;commit -m "":提交;stash:储藏
kubectl=get pods -A:Pod;get svc -A:Svc;get nodes:节点;logs -f --tail=100 :日志;describe pod :详情;apply -f :应用;exec -it :终端
kubectl get=pods -A:Pod;svc -A:Svc;deploy -A:Deploy;nodes:节点
helm=list -A:列表;install :安装;upgrade --install :升级安装;uninstall :卸载;repo update:更新源;status :状态
pm2=list:列表;logs --lines 100:日志;restart :重启;reload :重载;stop :停止;start :启动;monit:监控;save:保存
tmux=ls:列表;new -s :新建;attach -t :接入;kill-session -t :销毁
nginx=-t:校验;-s reload:重载
caddy=reload:重载配置;validate:校验配置;fmt --overwrite :格式化;version:版本;environ:环境
tailscale=status:组网状态;up:上线;down:下线;ip:节点IP;ping :连通测试;netcheck:网络检测
fail2ban-client=status:总状态;status sshd:SSH封禁;set sshd unbanip :解封IP;reload:重载
rclone=listremotes:远端列表;lsd :列目录;copy :复制;sync :同步;config:配置;version:版本
crontab=-l:查看定时;-e:编辑定时;-r:清空定时
openssl=x509 -in :查看证书;s_client -connect :测TLS;rand -hex 32:随机密钥;req -new :生成CSR
jq=.:格式化;-r :原始输出;-c :紧凑输出
ufw=status numbered:规则;status:状态;allow :放行;delete :删除;deny :拒绝;reload:重载;enable:启用
firewall-cmd=--list-all:规则;--add-port=:端口;--permanent :持久;--reload:重载
ss=-tulpn:监听;-antp:TCP;-s:统计
ip=a:IP;route:路由;link:链路;neigh:邻居
curl=-fsSL :拉取;-I :响应头;-k :免TLS;-X POST :POST;-s ifconfig.me:公网IP
tar=-xzvf :解压;-czvf :压缩;-tvf :预览
rsync=-avzP :同步;--delete :删多余
chmod=+x :执行;-R :递归;755 :755;644 :644
find=. -name :按名;. -type f :文件;. -mtime -1:24h内
grep=-rn :递归;-i :忽略大小写;-E :正则
ls=-la:全部;-lh:大小;-lt:时间
tail=-f -n 100 :实时日志;-n 50 :末尾50行
df=-h:磁盘;-Th:类型
du=-sh *:各项;-h --max-depth=1:一级
ps=aux:全部;aux | grep :筛选;-ef:完整
free=-h:人类可读;-m:MB显示;-g:GB显示;-h -s 2:每2秒刷新`)
)

func lookupScopedFlag(nonFlags []string, flag string, table map[string]map[string]bool) bool {
	if len(nonFlags) == 0 || !strings.HasPrefix(flag, "-") || strings.Contains(flag, "=") {
		return false
	}
	for n := len(nonFlags); n >= 1; n-- {
		key := strings.Join(nonFlags[:n], " ")
		if ov, ok := cmdBoolFlagOverrides[key]; ok && ov[flag] {
			return false
		}
		if m, ok := table[key]; ok && m[flag] {
			return true
		}
	}
	return false
}

func isFileFlagForNonFlags(nonFlags []string, flag string) bool {
	if flag == "--file" || flag == "--config" || flag == "--env-file" {
		return true
	}
	return lookupScopedFlag(nonFlags, flag, cmdFileFlags)
}

func isValueFlagForNonFlags(nonFlags []string, flag string) bool {
	return isFileFlagForNonFlags(nonFlags, flag) || lookupScopedFlag(nonFlags, flag, cmdValueFlags)
}

func collectNonFlags(tokens []string) []string {
	if len(tokens) == 0 {
		return nil
	}
	parts := make([]string, 0, len(tokens))
	parts = append(parts, cmdBase(tokens[0]))
	for i := 1; i < len(tokens); i++ {
		t := tokens[i]
		if strings.HasPrefix(t, "-") {
			if isValueFlagForNonFlags(parts, t) && i+1 < len(tokens) {
				i++
			}
			continue
		}
		parts = append(parts, strings.ToLower(t))
	}
	return parts
}

func isFileFlagForCmd(prefixTokens []string, flag string) bool {
	return isFileFlagForNonFlags(collectNonFlags(prefixTokens), flag)
}

func isValueFlagForCmd(prefixTokens []string, flag string) bool {
	return isValueFlagForNonFlags(collectNonFlags(prefixTokens), flag)
}

func hasPositionalArg(pre []string) bool {
	return len(collectNonFlags(pre)) > 1
}

func isSubcmdFilePath(pre []string) bool {
	nf := collectNonFlags(pre)
	if len(nf) < 2 {
		return false
	}
	if len(pre) >= 2 && isValueFlagForNonFlags(nf, pre[len(pre)-1]) {
		return false
	}
	return subcmdFilePaths[nf[0]+" "+nf[1]]
}

func isTarCombinedFileFlag(cmd, flag string) bool {
	if cmd != "tar" || len(flag) < 2 || flag[0] != '-' || flag[1] == '-' {
		return false
	}
	return flag[len(flag)-1] == 'f'
}

func NormalizedCmdPath(eff []string, endsWithSpace bool) string {
	if len(eff) == 0 || (len(eff) == 1 && !endsWithSpace) {
		return ""
	}
	pre := eff
	if !endsWithSpace {
		pre = eff[:len(eff)-1]
	}
	return strings.Join(collectNonFlags(pre), " ")
}

func matchSubcommandsForPath(cmdPath string, eff []string, endsWithSpace bool) []SubcmdSpec {
	if cmdPath == "" || len(eff) == 0 || (len(eff) == 1 && !endsWithSpace) {
		return nil
	}
	pre, cur := eff, ""
	if !endsWithSpace {
		pre, cur = eff[:len(eff)-1], strings.ToLower(eff[len(eff)-1])
	}
	if len(pre) > 1 && isValueFlagForCmd(pre[:len(pre)-1], pre[len(pre)-1]) {
		return nil
	}
	specs := subcmdTree[cmdPath]
	if len(specs) == 0 {
		return nil
	}
	out := make([]SubcmdSpec, 0, len(specs))
	for _, s := range specs {
		low := strings.ToLower(s.Token)
		if cur != "" && (!strings.HasPrefix(low, cur) || (low == cur && (!s.AppendSpace || endsWithSpace))) {
			continue
		}
		out = append(out, s)
	}
	return out
}

// hasDedicatedNonFileSlot reports whether the active argument position expects a non-file
// semantic value (such as a systemd service, container name, image tag, port, region, tmux session,
// PID/process, or non-file flag value), so universal file/dir fallback does not pollute it.
func hasDedicatedNonFileSlot(pre []string, cur string) bool {
	if len(pre) == 0 {
		return false
	}
	nf := collectNonFlags(pre)
	if len(nf) == 0 {
		return false
	}
	// Immediately after a non-file value flag (e.g. `journalctl -u `, `tmux attach -t `, `curl -X `, `grep -e `)
	lastTok := pre[len(pre)-1]
	if strings.HasPrefix(lastTok, "-") && !isFileFlagForNonFlags(nf, lastTok) && lookupScopedFlag(nf, lastTok, cmdValueFlags) {
		return true
	}

	c0 := nf[0]
	switch c0 {
	case "journalctl", "curl", "ss", "ip", "ufw", "firewall-cmd", "setip", "tmux",
		"kill", "pkill", "killall", "ping", "traceroute", "nslookup", "dig", "nc",
		"apt", "apt-get", "apk", "dnf", "yum", "tailscale", "fail2ban-client",
		"free", "df", "ps", "whoami", "uname", "uptime", "hostname", "export":
		return true
	case "ssh":
		return true
	}

	if len(nf) >= 2 {
		p2 := nf[0] + " " + nf[1]
		if dockerContainerCmdPaths[p2] {
			// `docker exec -it <container> <cmd>`: neither slot is a host file
			return true
		}
		if dockerImageCmdPaths[p2] || systemdServiceCmdPaths[p2] {
			return true
		}
		if p2 == "service" {
			return true
		}
		// Note: `git checkout` is in subcmdFilePaths so both branches AND CWD files can appear if desired,
		// whereas `git switch` / `git merge` / `git rebase` / `git branch` are pure branch slots.
		if p2 == "git switch" || p2 == "git merge" || p2 == "git rebase" || p2 == "git branch" {
			return true
		}
		if p2 == "pm2 restart" || p2 == "pm2 reload" || p2 == "pm2 stop" || p2 == "pm2 delete" || p2 == "pm2 logs" {
			return true
		}
	}
	if len(nf) >= 3 {
		p3 := nf[0] + " " + nf[1] + " " + nf[2]
		if dockerComposeServiceCmdPaths[p3] {
			return true
		}
	}
	_ = cur
	return false
}
