export namespace models {
	
	export class AppSettings {
	    theme: string;
	    autocompleteEnabled: boolean;
	    autocompleteFromHistory: boolean;
	    autocompleteFromShortcut: boolean;
	    autoOpenSftp: boolean;
	    sftpPanelPosition: string;
	    terminalFontFamily: string;
	    terminalFontSize: number;
	    defaultKeepAliveSeconds: number;
	    maxHistoryEntries: number;
	    recordCommands: boolean;
	    language: string;
	    monitorBarEnabled: boolean;
	    sftpFollowTerminal: boolean;
	    pasteGuardEnabled: boolean;
	    keywordHighlightEnabled: boolean;
	    autoSwitchEnglishIme: boolean;
	    checkUpdatesOnStartup: boolean;
	    syncRelayUrl?: string;
	    appProxyEnabled?: boolean;
	    appProxyType?: string;
	    appProxyHost?: string;
	    appProxyPort?: number;
	    appProxyUsername?: string;
	    appProxyPassword?: string;
	
	    static createFrom(source: any = {}) {
	        return new AppSettings(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.theme = source["theme"];
	        this.autocompleteEnabled = source["autocompleteEnabled"];
	        this.autocompleteFromHistory = source["autocompleteFromHistory"];
	        this.autocompleteFromShortcut = source["autocompleteFromShortcut"];
	        this.autoOpenSftp = source["autoOpenSftp"];
	        this.sftpPanelPosition = source["sftpPanelPosition"];
	        this.terminalFontFamily = source["terminalFontFamily"];
	        this.terminalFontSize = source["terminalFontSize"];
	        this.defaultKeepAliveSeconds = source["defaultKeepAliveSeconds"];
	        this.maxHistoryEntries = source["maxHistoryEntries"];
	        this.recordCommands = source["recordCommands"];
	        this.language = source["language"];
	        this.monitorBarEnabled = source["monitorBarEnabled"];
	        this.sftpFollowTerminal = source["sftpFollowTerminal"];
	        this.pasteGuardEnabled = source["pasteGuardEnabled"];
	        this.keywordHighlightEnabled = source["keywordHighlightEnabled"];
	        this.autoSwitchEnglishIme = source["autoSwitchEnglishIme"];
	        this.checkUpdatesOnStartup = source["checkUpdatesOnStartup"];
	        this.syncRelayUrl = source["syncRelayUrl"];
	        this.appProxyEnabled = source["appProxyEnabled"];
	        this.appProxyType = source["appProxyType"];
	        this.appProxyHost = source["appProxyHost"];
	        this.appProxyPort = source["appProxyPort"];
	        this.appProxyUsername = source["appProxyUsername"];
	        this.appProxyPassword = source["appProxyPassword"];
	    }
	}
	export class BuiltinTemplate {
	    id: string;
	    presetId?: string;
	    name: string;
	    category: string;
	    description: string;
	    safetyNote: string;
	    command: string;
	
	    static createFrom(source: any = {}) {
	        return new BuiltinTemplate(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.presetId = source["presetId"];
	        this.name = source["name"];
	        this.category = source["category"];
	        this.description = source["description"];
	        this.safetyNote = source["safetyNote"];
	        this.command = source["command"];
	    }
	}
	export class CommandRecord {
	    id: string;
	    command: string;
	    serverId: string;
	    serverName: string;
	    sessionId: string;
	    // Go type: time
	    executedAt: any;
	
	    static createFrom(source: any = {}) {
	        return new CommandRecord(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.command = source["command"];
	        this.serverId = source["serverId"];
	        this.serverName = source["serverName"];
	        this.sessionId = source["sessionId"];
	        this.executedAt = this.convertValues(source["executedAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class CommandShortcut {
	    id: string;
	    name: string;
	    command: string;
	    description: string;
	    category: string;
	    autoExecute: boolean;
	    pinned: boolean;
	    useCount: number;
	    // Go type: time
	    createdAt: any;
	    // Go type: time
	    updatedAt: any;
	
	    static createFrom(source: any = {}) {
	        return new CommandShortcut(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.command = source["command"];
	        this.description = source["description"];
	        this.category = source["category"];
	        this.autoExecute = source["autoExecute"];
	        this.pinned = source["pinned"];
	        this.useCount = source["useCount"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	        this.updatedAt = this.convertValues(source["updatedAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class CompletionItem {
	    command: string;
	    description: string;
	    category: string;
	    source: string;
	    insertText: string;
	    score: number;
	
	    static createFrom(source: any = {}) {
	        return new CompletionItem(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.command = source["command"];
	        this.description = source["description"];
	        this.category = source["category"];
	        this.source = source["source"];
	        this.insertText = source["insertText"];
	        this.score = source["score"];
	    }
	}
	export class HostMetrics {
	    sessionId: string;
	    supported: boolean;
	    latencyMs: number;
	    cpuPercent: number;
	    memUsedMb: number;
	    memTotalMb: number;
	    memPercent: number;
	    diskMount: string;
	    diskPercent: number;
	    netRxKbps: number;
	    netTxKbps: number;
	    load1: number;
	    cores: number;
	    hasGpu: boolean;
	    gpuUtil: number;
	    gpuName?: string;
	    // Go type: time
	    updatedAt: any;
	
	    static createFrom(source: any = {}) {
	        return new HostMetrics(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.sessionId = source["sessionId"];
	        this.supported = source["supported"];
	        this.latencyMs = source["latencyMs"];
	        this.cpuPercent = source["cpuPercent"];
	        this.memUsedMb = source["memUsedMb"];
	        this.memTotalMb = source["memTotalMb"];
	        this.memPercent = source["memPercent"];
	        this.diskMount = source["diskMount"];
	        this.diskPercent = source["diskPercent"];
	        this.netRxKbps = source["netRxKbps"];
	        this.netTxKbps = source["netTxKbps"];
	        this.load1 = source["load1"];
	        this.cores = source["cores"];
	        this.hasGpu = source["hasGpu"];
	        this.gpuUtil = source["gpuUtil"];
	        this.gpuName = source["gpuName"];
	        this.updatedAt = this.convertValues(source["updatedAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class JumpHostView {
	    mode: string;
	    serverId?: string;
	    host?: string;
	    port?: number;
	    username?: string;
	    authType?: string;
	    hasPassword: boolean;
	    sshKeyId?: string;
	    useMainProxy?: boolean;
	
	    static createFrom(source: any = {}) {
	        return new JumpHostView(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.mode = source["mode"];
	        this.serverId = source["serverId"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.username = source["username"];
	        this.authType = source["authType"];
	        this.hasPassword = source["hasPassword"];
	        this.sshKeyId = source["sshKeyId"];
	        this.useMainProxy = source["useMainProxy"];
	    }
	}
	export class JumpSaveReq {
	    mode: string;
	    serverId: string;
	    host: string;
	    port: number;
	    username: string;
	    authType: string;
	    password: string;
	    keepExistingPassword: boolean;
	    sshKeyId: string;
	    useMainProxy: boolean;
	
	    static createFrom(source: any = {}) {
	        return new JumpSaveReq(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.mode = source["mode"];
	        this.serverId = source["serverId"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.username = source["username"];
	        this.authType = source["authType"];
	        this.password = source["password"];
	        this.keepExistingPassword = source["keepExistingPassword"];
	        this.sshKeyId = source["sshKeyId"];
	        this.useMainProxy = source["useMainProxy"];
	    }
	}
	export class KeyDeployResult {
	    serverId: string;
	    serverName: string;
	    ok: boolean;
	    message: string;
	
	    static createFrom(source: any = {}) {
	        return new KeyDeployResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.serverId = source["serverId"];
	        this.serverName = source["serverName"];
	        this.ok = source["ok"];
	        this.message = source["message"];
	    }
	}
	export class PresetLoadResult {
	    added: number;
	    skipped: number;
	    templates: BuiltinTemplate[];
	
	    static createFrom(source: any = {}) {
	        return new PresetLoadResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.added = source["added"];
	        this.skipped = source["skipped"];
	        this.templates = this.convertValues(source["templates"], BuiltinTemplate);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ProxySaveReq {
	    type: string;
	    host: string;
	    port: number;
	    username: string;
	    password: string;
	    keepExistingPassword: boolean;
	
	    static createFrom(source: any = {}) {
	        return new ProxySaveReq(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.username = source["username"];
	        this.password = source["password"];
	        this.keepExistingPassword = source["keepExistingPassword"];
	    }
	}
	export class ProxyView {
	    type: string;
	    host: string;
	    port: number;
	    username: string;
	    hasPassword: boolean;
	
	    static createFrom(source: any = {}) {
	        return new ProxyView(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.type = source["type"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.username = source["username"];
	        this.hasPassword = source["hasPassword"];
	    }
	}
	export class RemoteFileContent {
	    path: string;
	    content: string;
	    size: number;
	
	    static createFrom(source: any = {}) {
	        return new RemoteFileContent(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.content = source["content"];
	        this.size = source["size"];
	    }
	}
	export class SFTPFileEntry {
	    name: string;
	    path: string;
	    isDir: boolean;
	    isSymlink: boolean;
	    size: number;
	    mode: string;
	    // Go type: time
	    modTime: any;
	
	    static createFrom(source: any = {}) {
	        return new SFTPFileEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.path = source["path"];
	        this.isDir = source["isDir"];
	        this.isSymlink = source["isSymlink"];
	        this.size = source["size"];
	        this.mode = source["mode"];
	        this.modTime = this.convertValues(source["modTime"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class SFTPListResult {
	    path: string;
	    parent: string;
	    entries: SFTPFileEntry[];
	
	    static createFrom(source: any = {}) {
	        return new SFTPListResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.path = source["path"];
	        this.parent = source["parent"];
	        this.entries = this.convertValues(source["entries"], SFTPFileEntry);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class SSHKeyMeta {
	    id: string;
	    name: string;
	    keyType: string;
	    fingerprint: string;
	    publicKey: string;
	    hasPassphrase: boolean;
	    comment?: string;
	    usageCount: number;
	    // Go type: time
	    createdAt: any;
	
	    static createFrom(source: any = {}) {
	        return new SSHKeyMeta(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.keyType = source["keyType"];
	        this.fingerprint = source["fingerprint"];
	        this.publicKey = source["publicKey"];
	        this.hasPassphrase = source["hasPassphrase"];
	        this.comment = source["comment"];
	        this.usageCount = source["usageCount"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ServerSaveRequest {
	    id: string;
	    name: string;
	    group: string;
	    color: string;
	    host: string;
	    port: number;
	    username: string;
	    authType: string;
	    password: string;
	    keepExistingPassword: boolean;
	    sshKeyId: string;
	    proxy: ProxySaveReq;
	    jumpHost: JumpSaveReq;
	    timeoutSeconds: number;
	    keepAliveSeconds: number;
	    defaultRemotePath: string;
	    startupCommand: string;
	    tmuxAutoAttach: boolean;
	    tmuxSessionName: string;
	    notes: string;
	
	    static createFrom(source: any = {}) {
	        return new ServerSaveRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.group = source["group"];
	        this.color = source["color"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.username = source["username"];
	        this.authType = source["authType"];
	        this.password = source["password"];
	        this.keepExistingPassword = source["keepExistingPassword"];
	        this.sshKeyId = source["sshKeyId"];
	        this.proxy = this.convertValues(source["proxy"], ProxySaveReq);
	        this.jumpHost = this.convertValues(source["jumpHost"], JumpSaveReq);
	        this.timeoutSeconds = source["timeoutSeconds"];
	        this.keepAliveSeconds = source["keepAliveSeconds"];
	        this.defaultRemotePath = source["defaultRemotePath"];
	        this.startupCommand = source["startupCommand"];
	        this.tmuxAutoAttach = source["tmuxAutoAttach"];
	        this.tmuxSessionName = source["tmuxSessionName"];
	        this.notes = source["notes"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class ServerView {
	    id: string;
	    name: string;
	    group: string;
	    color: string;
	    host: string;
	    port: number;
	    username: string;
	    authType: string;
	    hasPassword: boolean;
	    sshKeyId?: string;
	    proxy: ProxyView;
	    jumpHost: JumpHostView;
	    timeoutSeconds: number;
	    keepAliveSeconds: number;
	    defaultRemotePath: string;
	    startupCommand: string;
	    tmuxAutoAttach: boolean;
	    tmuxSessionName: string;
	    notes: string;
	    // Go type: time
	    createdAt: any;
	    // Go type: time
	    updatedAt: any;
	    // Go type: time
	    lastConnectedAt?: any;
	
	    static createFrom(source: any = {}) {
	        return new ServerView(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.group = source["group"];
	        this.color = source["color"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.username = source["username"];
	        this.authType = source["authType"];
	        this.hasPassword = source["hasPassword"];
	        this.sshKeyId = source["sshKeyId"];
	        this.proxy = this.convertValues(source["proxy"], ProxyView);
	        this.jumpHost = this.convertValues(source["jumpHost"], JumpHostView);
	        this.timeoutSeconds = source["timeoutSeconds"];
	        this.keepAliveSeconds = source["keepAliveSeconds"];
	        this.defaultRemotePath = source["defaultRemotePath"];
	        this.startupCommand = source["startupCommand"];
	        this.tmuxAutoAttach = source["tmuxAutoAttach"];
	        this.tmuxSessionName = source["tmuxSessionName"];
	        this.notes = source["notes"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	        this.updatedAt = this.convertValues(source["updatedAt"], null);
	        this.lastConnectedAt = this.convertValues(source["lastConnectedAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class SessionInfo {
	    sessionId: string;
	    serverId: string;
	    serverName: string;
	    host: string;
	    port: number;
	    username: string;
	    status: string;
	    sftpReady: boolean;
	    homeDir: string;
	    error?: string;
	    viaSummary?: string;
	    // Go type: time
	    createdAt: any;
	
	    static createFrom(source: any = {}) {
	        return new SessionInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.sessionId = source["sessionId"];
	        this.serverId = source["serverId"];
	        this.serverName = source["serverName"];
	        this.host = source["host"];
	        this.port = source["port"];
	        this.username = source["username"];
	        this.status = source["status"];
	        this.sftpReady = source["sftpReady"];
	        this.homeDir = source["homeDir"];
	        this.error = source["error"];
	        this.viaSummary = source["viaSummary"];
	        this.createdAt = this.convertValues(source["createdAt"], null);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class SyncImportSummary {
	    mode: string;
	    serversAdded: number;
	    serversUpdated: number;
	    keysAdded: number;
	    keysUpdated: number;
	    shortcutsAdded: number;
	    shortcutsUpdated: number;
	    templatesAdded: number;
	    templatesUpdated: number;
	
	    static createFrom(source: any = {}) {
	        return new SyncImportSummary(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.mode = source["mode"];
	        this.serversAdded = source["serversAdded"];
	        this.serversUpdated = source["serversUpdated"];
	        this.keysAdded = source["keysAdded"];
	        this.keysUpdated = source["keysUpdated"];
	        this.shortcutsAdded = source["shortcutsAdded"];
	        this.shortcutsUpdated = source["shortcutsUpdated"];
	        this.templatesAdded = source["templatesAdded"];
	        this.templatesUpdated = source["templatesUpdated"];
	    }
	}
	export class SyncReceivePreview {
	    previewId: string;
	    schemaVersion: number;
	    exportedAt: string;
	    sourcePlatform: string;
	    sourceDevice: string;
	    serverCount: number;
	    keyCount: number;
	    shortcutCount: number;
	    templateCount: number;
	
	    static createFrom(source: any = {}) {
	        return new SyncReceivePreview(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.previewId = source["previewId"];
	        this.schemaVersion = source["schemaVersion"];
	        this.exportedAt = source["exportedAt"];
	        this.sourcePlatform = source["sourcePlatform"];
	        this.sourceDevice = source["sourceDevice"];
	        this.serverCount = source["serverCount"];
	        this.keyCount = source["keyCount"];
	        this.shortcutCount = source["shortcutCount"];
	        this.templateCount = source["templateCount"];
	    }
	}
	export class SyncSendSession {
	    code: string;
	    qrText: string;
	    expiresAt: string;
	    relayUrl: string;
	    serverCount: number;
	    keyCount: number;
	    shortcutCount: number;
	    templateCount: number;
	
	    static createFrom(source: any = {}) {
	        return new SyncSendSession(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.code = source["code"];
	        this.qrText = source["qrText"];
	        this.expiresAt = source["expiresAt"];
	        this.relayUrl = source["relayUrl"];
	        this.serverCount = source["serverCount"];
	        this.keyCount = source["keyCount"];
	        this.shortcutCount = source["shortcutCount"];
	        this.templateCount = source["templateCount"];
	    }
	}
	export class DiagnosticEntry {
	    seq: number;
	    timestamp: string;
	    level: string;
	    domain: string;
	    stage: string;
	    code: string;
	    durationMs: number;
	    source: string;
	    detail: string;
	
	    static createFrom(source: any = {}) {
	        return new DiagnosticEntry(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.seq = source["seq"];
	        this.timestamp = source["timestamp"];
	        this.level = source["level"];
	        this.domain = source["domain"];
	        this.stage = source["stage"];
	        this.code = source["code"];
	        this.durationMs = source["durationMs"];
	        this.source = source["source"];
	        this.detail = source["detail"];
	    }
	}
	export class DiagnosticSummary {
	    totalRecorded: number;
	    errorCount: number;
	    entries: DiagnosticEntry[];
	
	    static createFrom(source: any = {}) {
	        return new DiagnosticSummary(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.totalRecorded = source["totalRecorded"];
	        this.errorCount = source["errorCount"];
	        this.entries = this.convertValues(source["entries"], DiagnosticEntry);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class UpdateCheckResult {
	    currentVersion: string;
	    latestVersion: string;
	    hasUpdate: boolean;
	    releaseUrl: string;
	    downloadUrl: string;
	    releaseNotes: string;
	    publishedAt: string;
	
	    static createFrom(source: any = {}) {
	        return new UpdateCheckResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.currentVersion = source["currentVersion"];
	        this.latestVersion = source["latestVersion"];
	        this.hasUpdate = source["hasUpdate"];
	        this.releaseUrl = source["releaseUrl"];
	        this.downloadUrl = source["downloadUrl"];
	        this.releaseNotes = source["releaseNotes"];
	        this.publishedAt = source["publishedAt"];
	    }
	}
	export class VaultLockState {
	    locked: boolean;
	    hasPassword: boolean;
	    vaultPath: string;
	    schemaVersion: number;
	
	    static createFrom(source: any = {}) {
	        return new VaultLockState(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.locked = source["locked"];
	        this.hasPassword = source["hasPassword"];
	        this.vaultPath = source["vaultPath"];
	        this.schemaVersion = source["schemaVersion"];
	    }
	}
	export class VaultSecurityInfo {
	    encrypted: boolean;
	    engine: string;
	    machineBound: boolean;
	    userBound: boolean;
	    vaultPath: string;
	    keyCount: number;
	    shortcutCount: number;
	    serverCount: number;
	
	    static createFrom(source: any = {}) {
	        return new VaultSecurityInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.encrypted = source["encrypted"];
	        this.engine = source["engine"];
	        this.machineBound = source["machineBound"];
	        this.userBound = source["userBound"];
	        this.vaultPath = source["vaultPath"];
	        this.keyCount = source["keyCount"];
	        this.shortcutCount = source["shortcutCount"];
	        this.serverCount = source["serverCount"];
	    }
	}
	export class TunnelRule {
	    id: string;
	    serverId: string;
	    name: string;
	    mode: string;
	    bindHost: string;
	    listenPort: number;
	    targetHost: string;
	    targetPort: number;
	    autoStart: boolean;
	    createdAt: string;
	    updatedAt: string;
	
	    static createFrom(source: any = {}) {
	        return new TunnelRule(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.serverId = source["serverId"];
	        this.name = source["name"];
	        this.mode = source["mode"];
	        this.bindHost = source["bindHost"];
	        this.listenPort = source["listenPort"];
	        this.targetHost = source["targetHost"];
	        this.targetPort = source["targetPort"];
	        this.autoStart = source["autoStart"];
	        this.createdAt = source["createdAt"];
	        this.updatedAt = source["updatedAt"];
	    }
	}
	export class TunnelView {
	    id: string;
	    serverId: string;
	    name: string;
	    mode: string;
	    bindHost: string;
	    listenPort: number;
	    targetHost: string;
	    targetPort: number;
	    autoStart: boolean;
	    createdAt: string;
	    updatedAt: string;
	    serverName: string;
	    status: string;
	    listenAddr: string;
	    targetAddr: string;
	    activeConns: number;
	    bytesTx: number;
	    bytesRx: number;
	    lastError?: string;
	
	    static createFrom(source: any = {}) {
	        return new TunnelView(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.serverId = source["serverId"];
	        this.name = source["name"];
	        this.mode = source["mode"];
	        this.bindHost = source["bindHost"];
	        this.listenPort = source["listenPort"];
	        this.targetHost = source["targetHost"];
	        this.targetPort = source["targetPort"];
	        this.autoStart = source["autoStart"];
	        this.createdAt = source["createdAt"];
	        this.updatedAt = source["updatedAt"];
	        this.serverName = source["serverName"];
	        this.status = source["status"];
	        this.listenAddr = source["listenAddr"];
	        this.targetAddr = source["targetAddr"];
	        this.activeConns = source["activeConns"];
	        this.bytesTx = source["bytesTx"];
	        this.bytesRx = source["bytesRx"];
	        this.lastError = source["lastError"];
	    }
	}
	export class ListeningPortItem {
	    proto: string;
	    localAddr: string;
	    port: number;
	    pid: number;
	    process: string;
	
	    static createFrom(source: any = {}) {
	        return new ListeningPortItem(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.proto = source["proto"];
	        this.localAddr = source["localAddr"];
	        this.port = source["port"];
	        this.pid = source["pid"];
	        this.process = source["process"];
	    }
	}
	export class ProcessItem {
	    pid: number;
	    user: string;
	    cpuPercent: number;
	    memPercent: number;
	    command: string;
	
	    static createFrom(source: any = {}) {
	        return new ProcessItem(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.pid = source["pid"];
	        this.user = source["user"];
	        this.cpuPercent = source["cpuPercent"];
	        this.memPercent = source["memPercent"];
	        this.command = source["command"];
	    }
	}
	export class DockerContainerItem {
	    id: string;
	    name: string;
	    image: string;
	    state: string;
	    status: string;
	    ports: string;
	
	    static createFrom(source: any = {}) {
	        return new DockerContainerItem(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.name = source["name"];
	        this.image = source["image"];
	        this.state = source["state"];
	        this.status = source["status"];
	        this.ports = source["ports"];
	    }
	}
	export class OpsSnapshot {
	    ports: ListeningPortItem[];
	    processes: ProcessItem[];
	    containers: DockerContainerItem[];
	    dockerAvailable: boolean;
	    collectedAt: string;
	
	    static createFrom(source: any = {}) {
	        return new OpsSnapshot(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.ports = this.convertValues(source["ports"], ListeningPortItem);
	        this.processes = this.convertValues(source["processes"], ProcessItem);
	        this.containers = this.convertValues(source["containers"], DockerContainerItem);
	        this.dockerAvailable = source["dockerAvailable"];
	        this.collectedAt = source["collectedAt"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}
	export class BatchExecRequest {
	    serverIds: string[];
	    group?: string;
	    command: string;
	    timeoutSec?: number;
	
	    static createFrom(source: any = {}) {
	        return new BatchExecRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.serverIds = source["serverIds"];
	        this.group = source["group"];
	        this.command = source["command"];
	        this.timeoutSec = source["timeoutSec"];
	    }
	}
	export class BatchExecResult {
	    serverId: string;
	    serverName: string;
	    host: string;
	    ok: boolean;
	    exitCode: number;
	    durationMs: number;
	    output: string;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new BatchExecResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.serverId = source["serverId"];
	        this.serverName = source["serverName"];
	        this.host = source["host"];
	        this.ok = source["ok"];
	        this.exitCode = source["exitCode"];
	        this.durationMs = source["durationMs"];
	        this.output = source["output"];
	        this.error = source["error"];
	    }
	}
	export class ServerLatencyResult {
	    serverId: string;
	    reachable: boolean;
	    latencyMs: number;
	    checkedAt: string;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new ServerLatencyResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.serverId = source["serverId"];
	        this.reachable = source["reachable"];
	        this.latencyMs = source["latencyMs"];
	        this.checkedAt = source["checkedAt"];
	        this.error = source["error"];
	    }
	}
	export class SFTPPeerTransferRequest {
	    srcSessionId: string;
	    srcPaths: string[];
	    dstSessionId?: string;
	    dstServerId?: string;
	    dstDir: string;
	
	    static createFrom(source: any = {}) {
	        return new SFTPPeerTransferRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.srcSessionId = source["srcSessionId"];
	        this.srcPaths = source["srcPaths"];
	        this.dstSessionId = source["dstSessionId"];
	        this.dstServerId = source["dstServerId"];
	        this.dstDir = source["dstDir"];
	    }
	}
	export class SFTPPeerTransferResult {
	    filesTransferred: number;
	    bytesTransferred: number;
	    dstDir: string;
	
	    static createFrom(source: any = {}) {
	        return new SFTPPeerTransferResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.filesTransferred = source["filesTransferred"];
	        this.bytesTransferred = source["bytesTransferred"];
	        this.dstDir = source["dstDir"];
	    }
	}
	export class VaultSnapshotInfo {
	    id: string;
	    createdAt: string;
	    reason: string;
	    sizeBytes: number;
	    serverCount: number;
	    keyCount: number;
	    shortcutCount: number;
	
	    static createFrom(source: any = {}) {
	        return new VaultSnapshotInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.id = source["id"];
	        this.createdAt = source["createdAt"];
	        this.reason = source["reason"];
	        this.sizeBytes = source["sizeBytes"];
	        this.serverCount = source["serverCount"];
	        this.keyCount = source["keyCount"];
	        this.shortcutCount = source["shortcutCount"];
	    }
	}
	export interface ProxyConfig {
	    type: string;
	    host: string;
	    port: number;
	    username: string;
	    password?: string;
	}
	export interface ProxyTestResult {
	    ok: boolean;
	    latencyMs: number;
	    message: string;
	}
	export interface SetipProvinceInfo {
	    index: number;
	    code: string;
	    name: string;
	    short: string;
	}
	export interface SetipComboPreset {
	    id: string;
	    name: string;
	    regions: string[];
	    comboKey: string;
	    updatedAt?: string;
	}
	export interface SetipRuleSpec {
	    ports: string;
	    regions: string;
	    enabled: boolean;
	    label?: string;
	}
	export interface SetipPortForwardSpec {
	    listenPort: string;
	    targetHost: string;
	    targetPort: string;
	    proto: string;
	    geoip?: string;
	    label?: string;
	    enabled: boolean;
	}
	export interface SetipServerConfig {
	    serverId: string;
	    mode: string;
	    rules: SetipRuleSpec[];
	    forwards?: SetipPortForwardSpec[];
	    whitelistV4?: string;
	    whitelistV6?: string;
	    enableNpm: boolean;
	    npmGroups?: string[];
	    npmCfRealIp: boolean;
	    lastPushedListAt?: string;
	    lastPushedScriptVersion?: string;
	    lastAppliedAt?: string;
	}
	export interface SetipListCacheStatus {
	    ready: boolean;
	    updatedAt?: string;
	    scriptVersion?: string;
	    scriptSha256?: string;
	    fileCount: number;
	    comboCount: number;
	    totalBytes: number;
	    combos: SetipComboPreset[];
	    provinces: SetipProvinceInfo[];
	}
	export interface SetipInspectResult {
	    serverId: string;
	    installed: boolean;
	    version?: string;
	    localScriptVersion?: string;
	    needsScriptUpgrade?: boolean;
	    legacyDetected?: boolean;
	    hasResiduals?: boolean;
	    arch?: string;
	    unconfirmed?: boolean;
	    mode: string;
	    paused: boolean;
	    enableCron: boolean;
	    rules: SetipRuleSpec[];
	    forwards?: SetipPortForwardSpec[];
	    whitelistV4?: string;
	    whitelistV6?: string;
	    enableNpm: boolean;
	    npmGroups?: string[];
	    npmCfRealIp: boolean;
	    cacheFileCount: number;
	    serverListUpdatedAt?: string;
	    localListUpdatedAt?: string;
	    needsListPush: boolean;
	}
	export interface SetipSyncPromptEvent {
	    sessionId: string;
	    serverId: string;
	    serverName: string;
	    serverListAt?: string;
	    localListAt?: string;
	    serverScriptVersion?: string;
	    localScriptVersion?: string;
	    needsScriptUpgrade?: boolean;
	    needsListRefresh: boolean;
	}
	export interface SetipUpgradeNPMGroup {
	    name: string;
	    regions: string;
	    enabled: boolean;
	}
	export interface SetipUpgradePlan {
	    serverId: string;
	    oldVersion: string;
	    targetVersion: string;
	    arch: string;
	    mode: string;
	    rules: SetipRuleSpec[];
	    forwards?: SetipPortForwardSpec[];
	    npmGroups?: SetipUpgradeNPMGroup[];
	    whitelistV4?: string;
	    whitelistV6?: string;
	    enableFw: boolean;
	    enablePf: boolean;
	    enableNpm: boolean;
	    enableCron: boolean;
	    warnings?: string[];
	    hasLegacyConf: boolean;
	    hasTomlConf: boolean;
	    hasBinary: boolean;
	    hasResiduals: boolean;
	    needUpgrade: boolean;
	}
	export interface SetipUpgradeResult {
	    serverId: string;
	    oldVersion: string;
	    newVersion: string;
	    mode: string;
	    arch: string;
	    fwRulesMigrated: number;
	    pfRulesMigrated: number;
	    npmGroupsMigrated: number;
	    rulesSkipped: number;
	    residualsCleaned: boolean;
	    backupPath: string;
	    warnings?: string[];
	    config: SetipServerConfig;
	}
	export interface RemoteProxyStatus {
	    sessionId: string;
	    enabled: boolean;
	    listenPort: number;
	    httpProxyUrl?: string;
	    socksProxyUrl?: string;
	    viaAppProxy: boolean;
	    transport?: string;
	    activeConns: number;
	    bytesTransferred: number;
	}
	export interface ProxyDownloadRequest {
	    sessionId: string;
	    url: string;
	    destPath?: string;
	    executeInTerminal: boolean;
	    scriptArgs?: string;
	}
	export interface ProxyDownloadResult {
	    sessionId: string;
	    url: string;
	    savedPath: string;
	    bytesWritten: number;
	    executed: boolean;
	}
	export interface ProxyDownloadProgressEvent {
	    sessionId: string;
	    url: string;
	    destPath?: string;
	    bytesRead: number;
	    totalBytes: number;
	    percent: number;
	    message: string;
	    done: boolean;
	    error?: string;
	}
	export interface ComposeImageUpdateItem {
	    service: string;
	    image: string;
	    localDigest?: string;
	    remoteDigest?: string;
	    hasUpdate: boolean;
	}
	export interface ComposeUpdatePrompt {
	    sessionId: string;
	    serverId: string;
	    dir: string;
	    composeFile: string;
	    images: ComposeImageUpdateItem[];
	    checkedAt: string;
	}

}

export namespace sshclient {
	
	export class SSHCacheClearResult {
	    removedKnownHosts: number;
	    clearedDirCaches: number;
	    knownHostsPath: string;
	
	    static createFrom(source: any = {}) {
	        return new SSHCacheClearResult(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.removedKnownHosts = source["removedKnownHosts"];
	        this.clearedDirCaches = source["clearedDirCaches"];
	        this.knownHostsPath = source["knownHostsPath"];
	    }
	}
	export class SSHCacheInfo {
	    knownHostsPath: string;
	    knownHostCount: number;
	    dirCacheCount: number;
	
	    static createFrom(source: any = {}) {
	        return new SSHCacheInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.knownHostsPath = source["knownHostsPath"];
	        this.knownHostCount = source["knownHostCount"];
	        this.dirCacheCount = source["dirCacheCount"];
	    }
	}

}

export namespace schema {
	
	export class FieldSpec {
	    name: string;
	    jsonKey: string;
	    type: string;
	    default?: any;
	    min?: number;
	    max?: number;
	    enumValues?: string[];
	    required?: boolean;
	    trim?: boolean;
	    secret?: boolean;
	    mergePolicy?: string;
	
	    static createFrom(source: any = {}) {
	        return new FieldSpec(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.name = source["name"];
	        this.jsonKey = source["jsonKey"];
	        this.type = source["type"];
	        this.default = source["default"];
	        this.min = source["min"];
	        this.max = source["max"];
	        this.enumValues = source["enumValues"];
	        this.required = source["required"];
	        this.trim = source["trim"];
	        this.secret = source["secret"];
	        this.mergePolicy = source["mergePolicy"];
	    }
	}
	export class EntitySchema {
	    entity: string;
	    version: number;
	    fields: FieldSpec[];
	
	    static createFrom(source: any = {}) {
	        return new EntitySchema(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.entity = source["entity"];
	        this.version = source["version"];
	        this.fields = this.convertValues(source["fields"], FieldSpec);
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}
