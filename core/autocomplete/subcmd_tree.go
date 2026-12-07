package autocomplete

import "strings"

type SubcmdSpec struct {
	Token, Desc string
	AppendSpace bool
}

func parseTree(raw string) map[string][]SubcmdSpec {
	m := make(map[string][]SubcmdSpec, 32)
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			m[k] = parseSpecs(v)
		}
	}
	m["apt-get"], m["yum"] = m["apt"], m["dnf"]
	return m
}

var (
	FileCentricCommands = wordSet("cd ls ll la dir cat less more head tail nano vi vim nvim bat code rm cp mv ln touch mkdir rmdir chmod chown unzip zip tar gunzip 7z gzip zcat sh bash zsh source . python python3 pip node go grep rg stat file du wc scp rsync diff sed awk find tree pushd realpath")
	DirOnlyCommands     = wordSet("cd rmdir pushd tree")
	SubcmdRoots         = wordSet("docker systemctl journalctl apt apt-get apk dnf yum git kubectl pm2 tmux nginx ufw firewall-cmd ss ip curl df ps kill free")
	// subcmdFilePaths maps normalized command+subcommand paths that accept local file/directory arguments directly.
	subcmdFilePaths = wordSetSlice(
		"git add",
		"git diff",
		"git checkout",
		"git rm",
		"git restore",
		"docker cp",
		"docker build",
		"pm2 start",
	)
	// dockerContainerCmdPaths maps normalized docker subcommand paths that accept live container names.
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
	)
	// cmdFileFlags maps command/subcommand paths to case-sensitive flags that expect a file/dir path argument.
	cmdFileFlags = map[string]map[string]bool{
		"docker compose": wordSet("-f --file --env-file --project-directory"),
		"docker build":   wordSet("-f --file"),
		"docker":         wordSet("--config"),
		"kubectl":        wordSet("-f --filename --kubeconfig"),
		"curl":           wordSet("-o --output -K --config -T --upload-file --cacert --cert --key"),
		"tar":            wordSet("-f --file -C -T -X"),
		"nginx":          wordSet("-c"),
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
		"kubectl":             wordSet("-n --namespace -o --output -l --selector --context -c --container --tail --since"),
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
	}
	// cmdBoolFlagOverrides disables an inherited root file/value flag on specific subcommands where it is boolean.
	cmdBoolFlagOverrides = map[string]map[string]bool{
		"docker logs":         wordSet("-f --follow"),
		"docker compose logs": wordSet("-f --follow"),
		"docker rm":           wordSet("-f --force"),
		"kubectl logs":        wordSet("-f --follow"),
	}

	RootCommandList = parseSpecs("docker :容器;systemctl :服务;journalctl :日志;git :Git;kubectl :K8s;apt :APT;apt-get :APT;apk :APK;dnf :DNF;yum :YUM;pm2 :PM2;tmux :终端;nginx :Nginx;ufw :防火墙;free :内存;find :查找;firewall-cmd :防火墙;ss :端口;ip :网络;curl :HTTP;tar :归档;rsync :同步;chmod :权限;chown :属主;grep :搜索;ls :列表;cd :目录;df :磁盘;du :大小;ps :进程;cat :查看;tail :末尾;head :开头;less :分页;nano :编辑;vim :编辑;vi :编辑;rm :删除;cp :复制;mv :移动;mkdir :目录;more :分页;mount :挂载;scp :复制;ssh :SSH;sudo :提权;sed :替换;screen :会话;service :服务;stat :属性;su :切换;top:监控;htop:监控;touch :创建;time :计时;traceroute :路由;kill :终止;lsof :端口;ln :链接;lsblk :块设备;last :登录;ping :连通;pkill :杀进程;python3 :Py3;pip :Pip;pwd:路径;unzip :解压;uname :系统;uptime:负载;useradd :建用户;usermod :改用户;node :Node;npm :NPM;nohup :后台;nslookup :DNS;nc :连接;go :Go;make :构建;certbot :证书;crontab :定时;wget :下载;watch :监控;which :定位;whoami:用户;wc :计数;echo :输出;env :环境;export :变量;exit:退出;bash :Shell;btop:监控;bat :查看;zip :压缩;zcat :解压看;zsh :Shell;rg :搜索;reboot:重启;realpath :绝对路径;hostname:主机名;history:历史;xargs :参数")

	// compoundRootL1 holds top L1 compound commands suggested for 2+ character 1st-token prefixes (scored 240..280).
	compoundRootL1 = parseSpecs("systemctl status :服务状态;systemctl restart :重启服务;systemctl enable --now :开机自启;docker ps -a:全部容器;docker compose :容器编排;docker logs -f --tail 100 :容器日志;docker exec -it :进入容器;git status:仓库状态;git pull --rebase:变基拉取;git log --oneline -20:提交日志;kubectl get pods -A:全部Pod;kubectl logs -f --tail=100 :Pod日志;kubectl apply -f :应用清单;tmux attach -t :接入会话;tmux ls:会话列表;ufw status:防火墙状态;ufw allow :放行端口;apt update && apt upgrade -y:刷新升级;apt install -y :安装软件;apk update && apk upgrade:刷新升级;nginx -t:校验语法;nginx -s reload:平滑重载;pm2 list:进程列表;pm2 logs --lines 100:实时日志;journalctl -xeu :服务错误日志;journalctl -u :服务日志")

	subcmdTree = parseTree(`
docker=ps -a:全部容器;compose :编排;logs -f --tail 100 :日志;ps:运行容器;exec -it :终端;images:镜像;restart :重启;stop :停止;start :启动;pull :拉取;stats:统计;rm -f :强删;inspect :详情;network ls:网络;volume ls:数据卷;system prune -af:清理;build -t :构建
docker compose=up -d:后台启动;down:停止;pull:拉取;logs -f --tail 100:日志;restart:重启;ps:状态;build:构建;exec :进容器;up -d --force-recreate:强制重建;pull && docker compose up -d:滚动更新
docker system=prune -af:清理;df:磁盘
docker network=ls:列表;inspect :详情
docker volume=ls:列表;prune:清理
systemctl=status :状态;restart :重启;reload :重载;start :启动;stop :停止;enable --now :自启;disable :禁启;daemon-reload:重载;list-units --failed:失败
journalctl=-u :服务日志;-xeu :服务错误;-xe --no-pager:错误;-f:跟踪;--since "1 hour ago":近1小时
apt=update:刷新;upgrade -y:升级;update && apt upgrade -y:刷新升级;install -y :安装;remove -y :卸载;autoremove -y:清依赖;search :搜索
apk=update:索引;upgrade:升级;update && apk upgrade:刷新升级;add --no-cache :安装;del :卸载;search :搜索;info:已装
dnf=update -y:更新;install -y :安装;remove -y :卸载;search :搜索
git=status:状态;pull --rebase:变基拉取;push:推送;log --oneline -20:日志;diff:变更;checkout :切分支;branch -a:分支;add .:暂存;commit -m "":提交;stash:储藏
kubectl=get pods -A:Pod;get svc -A:Svc;get nodes:节点;logs -f --tail=100 :日志;describe pod :详情;apply -f :应用;exec -it :终端
kubectl get=pods -A:Pod;svc -A:Svc;deploy -A:Deploy;nodes:节点
pm2=list:列表;logs --lines 100:日志;restart :重启;reload :重载;stop :停止;start :启动;monit:监控;save:保存
tmux=ls:列表;new -s :新建;attach -t :接入;kill-session -t :销毁
nginx=-t:校验;-s reload:重载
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
