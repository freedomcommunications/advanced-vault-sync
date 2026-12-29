import { App, Modal, Notice, Platform, Plugin, PluginSettingTab, Setting, TFile, requestUrl, debounce, FuzzySuggestModal } from "obsidian";
import { Api, ApiError, Change, HttpFn } from "./api";
import { fingerprint, generateDeviceKeys, sign, sha256hex, trustedMasterKeys, verifyApproval, fromUtf8 } from "./crypto";
import { DeviceInfo, Status, SyncEngine, SyncOptions, VaultFS } from "./engine";
import { IdbKV, KV } from "./kv";

// ---------- settings (data.json holds no keys) ----------

interface Settings {
	serverUrl: string;
	deviceName: string;
	vaultId: string;
	vaultName: string;
	syncSettings: boolean;
	syncThemes: boolean;
	syncSnippets: boolean;
	syncPlugins: boolean;
	excluded: string;
	maxFileMB: number;
	paused: boolean;
	autoUpdate: boolean;
	updateRepo: string;
	settingsRev: number;
}

/** Computers stream big files piece by piece; phones hold a file in memory, so they get a lower default. */
const DEFAULT_MAX_MB = () => (Platform.isMobile ? 200 : 5120);

const DEFAULTS: Settings = {
	serverUrl: "",
	deviceName: "",
	vaultId: "",
	vaultName: "",
	syncSettings: false,
	syncThemes: false,
	syncSnippets: false,
	syncPlugins: false,
	excluded: "",
	maxFileMB: 0,
	paused: false,
	autoUpdate: true,
	updateRepo: "freedomcommunications/advanced-vault-sync",
	settingsRev: 0,
};

interface StoredDevice {
	id: string;
	userId: string;
	name: string;
	signPriv: CryptoKey;
	signPub: string;
	ecdhPriv: CryptoKey;
	ecdhPub: string;
	approvalSig: string;
	status: string;
	statusReason?: string;
	serverUrl: string;
}

// ---------- adapters ----------

const http: HttpFn = async (req) => {
	const r = await requestUrl({ url: req.url, method: req.method, headers: req.headers, body: req.body, throw: false });
	return { status: r.status, text: r.text, arrayBuffer: r.arrayBuffer };
};

class ObsidianFS implements VaultFS {
	private node: any = null; // Node's fs on computers, for reading and writing big files in pieces
	private base = "";
	private cache: { path: string; data: Uint8Array } | null = null;

	constructor(
		private app: App,
		private skipDir: (dir: string) => boolean,
		private tmpDir: string,
	) {
		const a: any = app.vault.adapter;
		if (Platform.isDesktopApp && typeof a.getBasePath === "function") {
			try {
				this.node = (window as any).require("fs");
				this.base = a.getBasePath();
			} catch {
				this.node = null;
			}
		}
	}

	private full(path: string) {
		return `${this.base}/${path}`;
	}

	private async mkdirs(path: string) {
		const a = this.app.vault.adapter;
		const parts = path.split("/");
		for (let i = 1; i < parts.length; i++) {
			const dir = parts.slice(0, i).join("/");
			if (!(await a.exists(dir))) await a.mkdir(dir);
		}
	}

	async list(): Promise<string[]> {
		const out: string[] = [];
		const a = this.app.vault.adapter;
		const walk = async (dir: string) => {
			const l = await a.list(dir);
			for (const f of l.files) out.push(f.replace(/^\/+/, ""));
			for (const d of l.folders) {
				const rel = d.replace(/^\/+/, "");
				if (!this.skipDir(rel)) await walk(rel);
			}
		};
		await walk("/");
		return out;
	}

	async stat(path: string) {
		const s = await this.app.vault.adapter.stat(path);
		if (!s || s.type !== "file") return null;
		return { mtime: s.mtime, size: s.size };
	}

	async read(path: string) {
		return new Uint8Array(await this.app.vault.adapter.readBinary(path));
	}

	async write(path: string, data: Uint8Array) {
		this.cache = null;
		await this.mkdirs(path);
		await this.app.vault.adapter.writeBinary(path, data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer);
	}

	async trash(path: string) {
		this.cache = null;
		const a = this.app.vault.adapter;
		if (await a.exists(path)) await a.trashLocal(path);
	}

	async readRange(path: string, start: number, length: number): Promise<Uint8Array> {
		if (this.node) {
			const fh = await this.node.promises.open(this.full(path), "r");
			try {
				const buf = new Uint8Array(length);
				const { bytesRead } = await fh.read(buf, 0, length, start);
				return buf.subarray(0, bytesRead);
			} finally {
				await fh.close();
			}
		}
		// phones: read the file once and hand out pieces (phones keep a lower size limit)
		if (this.cache?.path !== path) this.cache = { path, data: await this.read(path) };
		return this.cache.data.slice(start, start + length);
	}

	async openWriter(path: string) {
		await this.mkdirs(path);
		if (this.node) {
			const fs = this.node;
			const full = this.full(path);
			const fh = await fs.promises.open(full, "w");
			return {
				write: async (d: Uint8Array) => {
					await fh.write(d);
				},
				close: async () => {
					await fh.close();
				},
				abort: async () => {
					await fh.close().catch(() => {});
					await fs.promises.rm(full, { force: true });
				},
			};
		}
		const parts: Uint8Array[] = [];
		return {
			write: async (d: Uint8Array) => {
				parts.push(d.slice());
			},
			close: async () => {
				const all = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
				let o = 0;
				for (const p of parts) {
					all.set(p, o);
					o += p.length;
				}
				await this.write(path, all);
			},
			abort: async () => {
				parts.length = 0;
			},
		};
	}

	async rename(from: string, to: string) {
		this.cache = null;
		const a = this.app.vault.adapter;
		await this.mkdirs(to);
		if (await a.exists(to)) await a.remove(to);
		await a.rename(from, to);
	}

	async remove(path: string) {
		this.cache = null;
		const a = this.app.vault.adapter;
		if (await a.exists(path)) await a.remove(path);
	}

	tmpPath(name: string) {
		return `${this.tmpDir}/${name}`;
	}
}

function osName(): string {
	if (Platform.isIosApp) return Platform.isTablet ? "iPad" : "iPhone";
	if (Platform.isAndroidApp) return Platform.isTablet ? "Android tablet" : "Android";
	if (Platform.isMacOS) return "macOS";
	if (Platform.isWin) return "Windows";
	if (Platform.isLinux) return "Linux";
	return "unknown";
}

/** On iPhone, Obsidian only connects over HTTPS to a server the phone trusts. */
function iosHint(url: string): string {
	if (!Platform.isIosApp) return "";
	const base = url.replace(/\/+$/, "").replace(/^https:/, "http:");
	return url.startsWith("http://")
		? ` iPhone needs the server's https:// address. Open ${base}/phone in Safari for the steps.`
		: ` On iPhone, check the server's certificate is installed and trusted (open the server's /phone page in Safari).`;
}

function newer(a: string, b: string): boolean {
	const pa = a.replace(/^v/, "").split(/[.-]/).map((x) => parseInt(x) || 0);
	const pb = b.replace(/^v/, "").split(/[.-]/).map((x) => parseInt(x) || 0);
	for (let i = 0; i < 3; i++) if ((pa[i] ?? 0) !== (pb[i] ?? 0)) return (pa[i] ?? 0) > (pb[i] ?? 0);
	return false;
}

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

// ---------- plugin ----------

export default class AdvancedVaultSync extends Plugin {
	settings: Settings = { ...DEFAULTS };
	kv!: KV;
	api!: Api;
	device: StoredDevice | null = null;
	engine: SyncEngine | null = null;
	statusEl!: HTMLElement;
	status: Status = { kind: "waiting", text: "Not set up" };
	logLines: string[] = [];
	private loopToken = 0;
	private offered = "";
	private settingsTab: SettingsTab | null = null;

	async onload() {
		await this.loadSettings();
		this.kv = new IdbKV(`${(this.app as any).appId ?? this.app.vault.getName()}:`);
		this.api = new Api(http, this.settings.serverUrl);
		this.api.pluginVersion = this.manifest.version;
		if (!this.settings.deviceName) this.settings.deviceName = `${osName()} – ${this.app.vault.getName()}`;

		this.statusEl = this.addStatusBarItem();
		this.statusEl.addClass("avs-status");
		this.statusEl.onClickEvent(() => new LogModal(this.app, this).open());
		this.setStatus(this.status);

		// phones have no status bar: this button syncs and shows the status
		this.addRibbonIcon("refresh-cw", "Vault Sync: sync now", async () => {
			new Notice(`Vault Sync: ${this.status.text}`);
			await this.syncNow(true);
		});
		// phones pause apps in the background: catch up as soon as Obsidian is back on screen
		this.registerDomEvent(document, "visibilitychange", () => {
			if (document.visibilityState !== "visible") return;
			if (this.engine) this.syncNow(false);
			else if (this.device?.status === "approved" || this.device?.status === "pending") this.restart();
		});

		this.settingsTab = new SettingsTab(this.app, this);
		this.addSettingTab(this.settingsTab);

		this.addCommand({ id: "sync-now", name: "Sync now", callback: () => this.syncNow(true) });
		this.addCommand({
			id: "pause-sync",
			name: "Pause or resume sync",
			callback: async () => {
				this.settings.paused = !this.settings.paused;
				await this.saveSettings();
				new Notice(this.settings.paused ? "Sync paused" : "Sync resumed");
				this.restart();
			},
		});
		this.addCommand({
			id: "version-history",
			name: "Version history for this note",
			checkCallback: (checking) => {
				const f = this.app.workspace.getActiveFile();
				if (!f || !this.engine) return false;
				if (!checking) new HistoryModal(this.app, this, f).open();
				return true;
			},
		});
		this.addCommand({
			id: "restore-deleted",
			name: "Restore deleted files",
			checkCallback: (checking) => {
				if (!this.engine) return false;
				if (!checking) new DeletedModal(this.app, this).open();
				return true;
			},
		});
		this.addCommand({ id: "show-conflicts", name: "Show conflict copies", callback: () => new ConflictsModal(this.app).open() });
		this.addCommand({ id: "show-log", name: "Show sync log", callback: () => new LogModal(this.app, this).open() });
		this.addCommand({ id: "update-now", name: "Update the plugin now", callback: () => this.checkPluginUpdate(true, true) });

		const schedule = debounce(() => this.syncNow(false), 2000, true);
		this.registerEvent(this.app.vault.on("modify", schedule));
		this.registerEvent(this.app.vault.on("create", schedule));
		this.registerEvent(this.app.vault.on("delete", schedule));
		this.registerEvent(this.app.vault.on("rename", schedule));
		this.registerInterval(window.setInterval(() => this.syncNow(false), 60_000));

		this.app.workspace.onLayoutReady(() => {
			this.restart();
			window.setTimeout(() => this.checkPluginUpdate(), 15_000);
		});
		this.registerInterval(window.setInterval(() => this.checkPluginUpdate(), 12 * 60 * 60 * 1000));
	}

	onunload() {
		this.loopToken++;
		if (this.engine) this.engine.stopped = true;
	}

	async loadSettings() {
		this.settings = Object.assign({}, DEFAULTS, await this.loadData());
		if (!this.settings.maxFileMB) this.settings.maxFileMB = DEFAULT_MAX_MB();
		if (this.settings.settingsRev < 1) {
			// big files go in pieces now: lift the old 100 MB default
			if (this.settings.maxFileMB === 100) this.settings.maxFileMB = DEFAULT_MAX_MB();
			this.settings.settingsRev = 1;
			await this.saveSettings();
		}
	}

	async saveSettings() {
		await this.saveData(this.settings);
	}

	log(msg: string) {
		const line = `${new Date().toLocaleTimeString()}  ${msg}`;
		this.logLines.push(line);
		if (this.logLines.length > 500) this.logLines.shift();
		console.log("[Advanced Vault Sync]", msg);
	}

	setStatus(s: Status) {
		this.status = s;
		const icon: Record<string, string> = { synced: "✓", syncing: "↻", offline: "⚠", conflict: "⚠", error: "✕", waiting: "…", readonly: "✓" };
		this.statusEl.setText(`${icon[s.kind] ?? ""} Vault Sync`);
		this.statusEl.setAttr("aria-label", s.text);
		this.statusEl.setAttr("data-tooltip-position", "top");
		this.statusEl.toggleClass("avs-bad", s.kind === "error" || s.kind === "offline" || s.kind === "conflict");
	}

	syncOptions = (): SyncOptions => ({
		configDir: this.app.vault.configDir,
		pluginId: this.manifest.id,
		syncSettings: this.settings.syncSettings,
		syncThemes: this.settings.syncThemes,
		syncSnippets: this.settings.syncSnippets,
		syncPlugins: this.settings.syncPlugins,
		excluded: this.settings.excluded.split("\n").map((x) => x.trim()).filter(Boolean),
		maxFileMB: this.settings.maxFileMB,
	});

	private skipDir = (dir: string): boolean => {
		const o = this.syncOptions();
		if (dir === ".git" || dir === ".trash") return true;
		if (dir === o.configDir) return !(o.syncSettings || o.syncThemes || o.syncSnippets || o.syncPlugins);
		if (dir.startsWith(".") && !dir.startsWith(o.configDir)) return true;
		return false;
	};

	async loadDevice(): Promise<StoredDevice | null> {
		const d = await this.kv.get<StoredDevice>("device");
		this.device = d && d.serverUrl === this.settings.serverUrl ? d : null;
		if (this.device) this.api.identity = { deviceId: this.device.id, signPriv: this.device.signPriv };
		else this.api.identity = null;
		return this.device;
	}

	/** (Re)starts everything: checks approval, builds the sync engine and starts listening. */
	async restart() {
		const token = ++this.loopToken;
		if (this.engine) this.engine.stopped = true;
		this.engine = null;
		this.api.baseUrl = this.settings.serverUrl.replace(/\/+$/, "");
		await this.loadDevice();
		if (!this.settings.serverUrl || !this.device) {
			this.setStatus({ kind: "waiting", text: "Not set up — open Settings → Advanced Vault Sync" });
			return;
		}
		if (this.settings.paused) {
			this.setStatus({ kind: "waiting", text: "Paused" });
			return;
		}
		// wait for approval
		let backoff = 10_000;
		while (token === this.loopToken) {
			try {
				const ok = await this.refreshDevice();
				if (ok) break;
				backoff = 30_000;
			} catch (e) {
				this.setStatus({ kind: "offline", text: (e as Error).message + iosHint(this.settings.serverUrl) });
				backoff = Math.min(backoff * 2, 120_000);
			}
			await sleep(backoff);
		}
		if (token !== this.loopToken) return;
		this.checkPluginUpdate();
		if (!this.settings.vaultId) {
			this.setStatus({ kind: "waiting", text: "Approved — pick a vault in settings" });
			return;
		}
		this.engine = this.makeEngine();
		this.listen(token);
	}

	makeEngine(): SyncEngine {
		const d = this.device!;
		const info: DeviceInfo = {
			id: d.id,
			userId: d.userId,
			name: d.name,
			signPriv: d.signPriv,
			signPub: d.signPub,
			ecdhPriv: d.ecdhPriv,
			ecdhPub: d.ecdhPub,
			approvalSig: d.approvalSig,
		};
		const tmpDir = `${this.app.vault.configDir}/plugins/${this.manifest.id}/tmp`;
		return new SyncEngine(this.api, this.kv, new ObsidianFS(this.app, this.skipDir, tmpDir), info, this.settings.vaultId, this.syncOptions, {
			notice: (m) => new Notice(`Vault Sync: ${m}`, 8000),
			status: (s) => this.setStatus(s),
			log: (m) => this.log(m),
		});
	}

	/** Asks the server for this device's status. Returns true once approved and verified. */
	async refreshDevice(): Promise<boolean> {
		const d = this.device!;
		const r = await this.api.device();
		d.status = r.status;
		d.statusReason = r.status_reason;
		if (r.status === "approved") {
			const pin = await this.kv.get<string>("master_pin");
			const info = await this.api.info();
			const masters = pin ? await trustedMasterKeys(info.chain, pin) : null;
			if (!masters) throw new Error("Server key doesn't match the one this device trusted");
			const ok = await verifyApproval(masters, { device_id: d.id, user_id: d.userId, sign_pub: d.signPub, ecdh_pub: d.ecdhPub, approval_sig: r.approval_sig });
			if (!ok) throw new Error("The approval isn't signed by the server's master key");
			d.approvalSig = r.approval_sig;
		}
		await this.kv.set("device", d);
		this.settingsTab?.refreshIfOpen();
		if (r.status === "pending") this.setStatus({ kind: "waiting", text: "Waiting for approval on the server's web page" });
		if (r.status === "denied" || r.status === "revoked") {
			this.setStatus({ kind: "error", text: `This device was ${r.status}${r.status_reason ? ` (${r.status_reason})` : ""}` });
		}
		return r.status === "approved";
	}

	private async listen(token: number) {
		const eng = this.engine!;
		try {
			await eng.sync();
		} catch {
			/* status already shows it */
		}
		let backoff = 5_000;
		while (token === this.loopToken && !eng.stopped) {
			try {
				const r = await this.api.wait(eng.vaultId, eng.lastSeq);
				backoff = 5_000;
				if (r.latest > eng.lastSeq) await eng.sync();
			} catch (e) {
				if (e instanceof ApiError && e.status === 403) {
					this.log(`Server refused: ${e.message}`);
					await this.refreshDevice().catch(() => {});
					if (token === this.loopToken) this.restart();
					return;
				}
				await sleep(backoff);
				backoff = Math.min(backoff * 2, 60_000);
				eng.sync().catch(() => {});
			}
		}
	}

	async syncNow(manual: boolean) {
		if (!this.engine || this.settings.paused) {
			if (manual) new Notice("Vault Sync isn't running. Check its settings.");
			return;
		}
		try {
			await this.engine.sync();
			if (manual) new Notice(`Vault Sync: ${this.status.text}`);
		} catch (e) {
			if (manual) new Notice(`Vault Sync: ${(e as Error).message}`);
		}
	}

	// ---------- setup steps (called from settings) ----------

	async connect(url: string): Promise<{ fingerprint: string; pub: string; version: string }> {
		const api = new Api(http, url);
		const info = await api.info();
		return { fingerprint: info.fingerprint, pub: info.master_pub, version: info.version };
	}

	async registerDevice(username: string, password: string): Promise<void> {
		const pin = await this.kv.get<string>("master_pin");
		if (!pin) throw new Error("Connect to the server first");
		const keys = await generateDeviceKeys();
		const time = Date.now();
		const sig = await sign(keys.signPriv, `avs-register\n${username}\n${keys.signPub}\n${keys.ecdhPub}\n${time}`);
		const r = await this.api.register({
			username,
			password,
			device_name: this.settings.deviceName,
			os: osName(),
			sign_pub: keys.signPub,
			ecdh_pub: keys.ecdhPub,
			plugin_version: this.manifest.version,
			time,
			sig,
		});
		if (r.master_pub !== pin) {
			const info = await this.api.info();
			if (!(await trustedMasterKeys(info.chain, pin))) throw new Error("Server key changed during registration; connect again");
		}
		const dev: StoredDevice = {
			id: r.device_id,
			userId: r.user_id,
			name: this.settings.deviceName,
			signPriv: keys.signPriv,
			signPub: keys.signPub,
			ecdhPriv: keys.ecdhPriv,
			ecdhPub: keys.ecdhPub,
			approvalSig: "",
			status: r.status,
			serverUrl: this.settings.serverUrl,
		};
		await this.kv.set("device", dev);
		this.log(`Registered as ${dev.name}; waiting for approval.`);
		this.restart();
	}

	async unregister() {
		this.loopToken++;
		if (this.engine) this.engine.stopped = true;
		this.engine = null;
		await this.kv.delPrefix("");
		this.device = null;
		this.api.identity = null;
		this.settings.vaultId = "";
		this.settings.vaultName = "";
		await this.saveSettings();
		this.setStatus({ kind: "waiting", text: "Not set up" });
	}

	async chooseVault(id: string, name: string, initialized: boolean, mode: string) {
		await this.api.join(id);
		if (this.settings.vaultId !== id) {
			this.settings.vaultId = id;
			this.settings.vaultName = name;
			await this.saveSettings();
		}
		const eng = this.makeEngine();
		if (!initialized) {
			if (mode !== "rw") throw new Error("This vault hasn't been set up yet, and you have read-only access. Ask someone with read/write access to set it up first.");
			const text = await eng.initVault();
			await new Promise<void>((resolve) => new RecoveryShowModal(this.app, text, resolve).open());
		}
		this.restart();
	}

	async useRecoveryKey(text: string) {
		const eng = this.engine ?? this.makeEngine();
		const n = await eng.useRecoveryKey(text);
		new Notice(`Vault Sync: unlocked ${n} key version(s).`);
		this.restart();
	}

	// ---------- plugin self-update (from the server and from GitHub) ----------

	/** Looks for a newer plugin on the server and in the GitHub repo, and offers the newest. */
	async checkPluginUpdate(force = false, installNow = false) {
		if (!this.settings.autoUpdate && !force) return;
		if (installNow) new Notice("Vault Sync: checking for updates…");
		const found: UpdateOffer[] = [];
		const problems: string[] = [];
		if (this.api.identity && this.device?.status === "approved") {
			try {
				const m = await this.api.pluginManifest();
				if (m.version && m.files["main.js"] && m.files["manifest.json"]) found.push({ source: "server", version: m.version, files: m.files, urls: {} });
			} catch (e) {
				problems.push(`server: ${(e as Error).message}`);
			}
		}
		const repo = parseRepo(this.settings.updateRepo);
		if (repo) {
			try {
				const o = await githubOffer(repo);
				if (o) found.push(o);
			} catch (e) {
				problems.push(`GitHub: ${(e as Error).message}`);
			}
		}
		for (const p of problems) this.log(`Plugin update check — ${p}`);
		let best: UpdateOffer | null = null;
		for (const o of found) {
			if (!newer(o.version, this.manifest.version)) continue;
			if (!best || newer(o.version, best.version)) best = o; // equal versions: the server (checked first) wins
		}
		if (!best) {
			if (force) new Notice(`Vault Sync plugin is up to date (${this.manifest.version}).${problems.length ? " Some checks failed; see the sync log." : ""}`);
			return;
		}
		if (installNow) {
			try {
				new Notice(`Vault Sync: installing ${best.version}…`);
				await this.installUpdate(best);
				new Notice(`Vault Sync updated to ${best.version}.`);
			} catch (e) {
				new Notice(`Vault Sync update failed: ${(e as Error).message}`);
			}
			return;
		}
		if (!force && this.offered === best.version) return; // asked once this session already
		this.offered = best.version;
		new UpdateModal(this.app, this, best).open();
	}

	async installUpdate(o: UpdateOffer) {
		const dir = this.manifest.dir!;
		const got: Record<string, Uint8Array> = {};
		for (const [name, hash] of Object.entries(o.files)) {
			const data = o.source === "server" ? await this.api.pluginFile(name) : await download(o.urls[name]);
			if ((await sha256hex(data)) !== hash) throw new Error(`${name} didn't match its checksum`);
			got[name] = data;
		}
		const m = JSON.parse(fromUtf8(got["manifest.json"]));
		if (m.id !== this.manifest.id) throw new Error("that release is for a different plugin");
		for (const [name, data] of Object.entries(got)) {
			await this.app.vault.adapter.writeBinary(`${dir}/${name}`, data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength) as ArrayBuffer);
		}
		this.log(`Plugin updated to ${o.version} from ${o.source === "server" ? "the server" : "GitHub"}.`);
		const plugins = (this.app as any).plugins;
		await plugins.disablePlugin(this.manifest.id);
		await plugins.enablePlugin(this.manifest.id);
	}
}

// ---------- update helpers ----------

interface UpdateOffer {
	source: "server" | "github";
	version: string;
	files: Record<string, string>; // file name -> sha256
	urls: Record<string, string>; // GitHub download addresses
}

/** Accepts "owner/name", "github.com/owner/name" or a full https address. */
export function parseRepo(s: string): string | null {
	const t = s.trim().replace(/\.git$/, "").replace(/\/+$/, "");
	const m = /^(?:https?:\/\/)?(?:www\.)?(?:github\.com\/)?([A-Za-z0-9-]+)\/([A-Za-z0-9._-]+)$/.exec(t);
	return m ? `${m[1]}/${m[2]}` : null;
}

async function download(url: string): Promise<Uint8Array> {
	const r = await requestUrl({ url, method: "GET", throw: false });
	if (r.status !== 200) throw new Error(`download failed (${r.status})`);
	return new Uint8Array(r.arrayBuffer);
}

/** Reads the repo's latest release. Needs main.js, manifest.json and checksums.txt as release files. */
async function githubOffer(repo: string): Promise<UpdateOffer | null> {
	const r = await requestUrl({ url: `https://api.github.com/repos/${repo}/releases/latest`, headers: { Accept: "application/vnd.github+json" }, throw: false });
	if (r.status === 404) throw new Error(`no published release in ${repo}`);
	if (r.status !== 200) throw new Error(`GitHub answered ${r.status}`);
	const rel = r.json as { tag_name: string; assets: { name: string; browser_download_url: string }[] };
	const urls: Record<string, string> = {};
	for (const a of rel.assets) urls[a.name] = a.browser_download_url;
	if (!urls["main.js"] || !urls["manifest.json"]) return null;
	if (!urls["checksums.txt"]) throw new Error("the release has no checksums.txt, so it can't be checked");
	const sums: Record<string, string> = {};
	for (const line of fromUtf8(await download(urls["checksums.txt"])).split("\n")) {
		const [h, n] = line.trim().split(/\s+/);
		if (h && n) sums[n.replace(/^\*/, "")] = h;
	}
	const files: Record<string, string> = {};
	for (const n of ["manifest.json", "main.js", "styles.css"]) {
		if (!urls[n]) continue;
		if (!sums[n]) throw new Error(`checksums.txt has no line for ${n}`);
		files[n] = sums[n];
	}
	return { source: "github", version: rel.tag_name.replace(/^v/, ""), files, urls };
}

// ---------- settings tab ----------

class SettingsTab extends PluginSettingTab {
	private user = "";
	private pass = "";
	private vaults: { id: string; name: string; mode: string; initialized: boolean; key_version: number }[] | null = null;
	private open = false;

	constructor(app: App, private plugin: AdvancedVaultSync) {
		super(app, plugin);
	}

	refreshIfOpen() {
		if (this.open) this.display();
	}

	hide() {
		this.open = false;
	}

	async display() {
		this.open = true;
		const p = this.plugin;
		const el = this.containerEl;
		el.empty();
		el.createEl("h2", { text: "Advanced Vault Sync" });
		el.createEl("p", { cls: "setting-item-description", text: `Status: ${p.status.text}` });
		new Setting(el)
			.setName(`Plugin version ${p.manifest.version}`)
			.setDesc("Checks GitHub and your server now and installs a newer version right away.")
			.addButton((b) =>
				b.setButtonText("Update now").onClick(async () => {
					b.setDisabled(true);
					await p.checkPluginUpdate(true, true);
					b.setDisabled(false);
				}),
			);

		// --- server ---
		el.createEl("h3", { text: "Server" });
		const pin = await p.kv.get<string>("master_pin");
		let urlDraft = p.settings.serverUrl;
		new Setting(el)
			.setName("Server address")
			.setDesc(Platform.isIosApp ? "On iPhone/iPad use the https:// address from the server's Phone setup page, for example https://10.10.0.5:8791" : "For example http://10.10.0.5:8790")
			.addText((t) => t.setPlaceholder("http://server:8790").setValue(urlDraft).onChange((v) => (urlDraft = v.trim())))
			.addButton((b) =>
				b.setButtonText(pin && urlDraft === p.settings.serverUrl ? "Reconnect" : "Connect").onClick(async () => {
					try {
						const info = await p.connect(urlDraft);
						new FingerprintModal(this.app, urlDraft, info.fingerprint, async () => {
							if (p.settings.serverUrl !== urlDraft || pin !== info.pub) {
								await p.unregister();
							}
							p.settings.serverUrl = urlDraft;
							await p.saveSettings();
							await p.kv.set("master_pin", info.pub);
							p.api.baseUrl = urlDraft;
							this.display();
						}).open();
					} catch (e) {
						new Notice(`Couldn't reach ${urlDraft}: ${(e as Error).message}.${iosHint(urlDraft)}`, 12000);
					}
				}),
			);
		if (Platform.isIosApp && urlDraft.startsWith("http://")) {
			el.createEl("p", { cls: "mod-warning", text: `iPhone/iPad can't use http:// addresses.${iosHint(urlDraft)}` });
		}
		if (pin) new Setting(el).setName("Server key fingerprint").setDesc(await fingerprint(pin));
		if (!p.settings.serverUrl || !pin) return;

		// --- device ---
		el.createEl("h3", { text: "This device" });
		const dev = await p.loadDevice();
		if (!dev) {
			new Setting(el).setName("Device name").addText((t) =>
				t.setValue(p.settings.deviceName).onChange(async (v) => {
					p.settings.deviceName = v.trim();
					await p.saveSettings();
				}),
			);
			new Setting(el).setName("Username").addText((t) => t.setValue(this.user).onChange((v) => (this.user = v.trim())));
			new Setting(el)
				.setName("Password")
				.setDesc("Used once to register this device. It isn't saved.")
				.addText((t) => {
					t.inputEl.type = "password";
					t.onChange((v) => (this.pass = v));
				});
			new Setting(el).addButton((b) =>
				b
					.setButtonText("Register")
					.setCta()
					.onClick(async () => {
						if (!this.user || !this.pass || !p.settings.deviceName) {
							new Notice("Fill in device name, username and password.");
							return;
						}
						b.setDisabled(true);
						try {
							await p.registerDevice(this.user, this.pass);
							this.pass = "";
							new Notice("Registered. Approve this device on the server's web page.");
						} catch (e) {
							new Notice(`Registration failed: ${(e as Error).message}`);
						}
						this.display();
					}),
			);
			return;
		}
		new Setting(el).setName(dev.name).setDesc(`Status: ${dev.status}${dev.statusReason ? ` (${dev.statusReason})` : ""}`).addButton((b) =>
			b.setButtonText("Check now").onClick(async () => {
				try {
					await p.refreshDevice();
				} catch (e) {
					new Notice((e as Error).message);
				}
				this.display();
				if (dev.status === "approved" && !p.engine) p.restart();
			}),
		);
		new Setting(el).setName("Device key fingerprint").setDesc(`${await fingerprint(dev.signPub)} — the web page shows the same one`);
		if (dev.status !== "approved") {
			el.createEl("p", {
				cls: "setting-item-description",
				text: dev.status === "pending" ? "Open the server's web page → Devices, check the fingerprint, and press Approve." : "Ask the admin to re-approve this device, or unregister and register again.",
			});
			this.dangerZone(el);
			return;
		}

		// --- vault ---
		el.createEl("h3", { text: "Vault" });
		if (!this.vaults) {
			try {
				this.vaults = (await p.api.vaults()).vaults;
			} catch (e) {
				el.createEl("p", { text: `Couldn't load vaults: ${(e as Error).message}` });
			}
		}
		let pick = p.settings.vaultId;
		const vs = this.vaults ?? [];
		if (!vs.length) {
			el.createEl("p", { cls: "setting-item-description", text: "Your user has no vaults yet. Ask the admin to create one and give you access." });
		} else {
			new Setting(el)
				.setName("Sync this Obsidian vault with")
				.setDesc(p.settings.vaultId ? `Now: ${p.settings.vaultName}` : "Not chosen yet")
				.addDropdown((d) => {
					d.addOption("", "Choose…");
					for (const v of vs) d.addOption(v.id, `${v.name}${v.mode === "ro" ? " (read-only)" : ""}${v.initialized ? "" : " — not set up"}`);
					d.setValue(pick).onChange((v) => (pick = v));
				})
				.addButton((b) =>
					b
						.setButtonText("Use this vault")
						.setCta()
						.onClick(async () => {
							const v = vs.find((x) => x.id === pick);
							if (!v) return;
							b.setDisabled(true);
							try {
								await p.chooseVault(v.id, v.name, v.initialized, v.mode);
							} catch (e) {
								new Notice((e as Error).message);
							}
							this.vaults = null;
							this.display();
						}),
				);
		}
		if (p.settings.vaultId) {
			new Setting(el)
				.setName("Recovery key")
				.setDesc("Unlock this vault with the recovery key saved when it was set up, if no other device is online to share the key.")
				.addButton((b) => b.setButtonText("Enter recovery key").onClick(() => new RecoveryEnterModal(this.app, p).open()));
		}

		// --- what syncs ---
		el.createEl("h3", { text: "What syncs" });
		el.createEl("p", { cls: "setting-item-description", text: "All notes and attachments sync. These add parts of the .obsidian folder:" });
		const toggle = (name: string, key: "syncSettings" | "syncThemes" | "syncSnippets" | "syncPlugins", desc: string) =>
			new Setting(el)
				.setName(name)
				.setDesc(desc)
				.addToggle((t) =>
					t.setValue(p.settings[key]).onChange(async (v) => {
						p.settings[key] = v;
						await p.saveSettings();
					}),
				);
		toggle("Settings", "syncSettings", "Obsidian's settings files (not the workspace layout).");
		toggle("Themes", "syncThemes", "Installed themes.");
		toggle("CSS snippets", "syncSnippets", "Your snippets folder.");
		toggle("Other plugins", "syncPlugins", "Other community plugins and their settings.");
		new Setting(el)
			.setName("Excluded folders")
			.setDesc("One folder per line. These never sync.")
			.addTextArea((t) =>
				t.setValue(p.settings.excluded).onChange(async (v) => {
					p.settings.excluded = v;
					await p.saveSettings();
				}),
			);
		new Setting(el)
			.setName("Largest file to sync (MB)")
			.setDesc(
				Platform.isMobile
					? "Bigger files are skipped on this phone. Phones hold a whole file in memory, so keep this modest (default 200). The server has its own limit too."
					: "Default 5120 (5 GB). Big files are sent in 8 MB pieces. The server has its own limit too.",
			)
			.addText((t) =>
				t.setValue(String(p.settings.maxFileMB)).onChange(async (v) => {
					const n = parseInt(v);
					if (n > 0) {
						p.settings.maxFileMB = n;
						await p.saveSettings();
					}
				}),
			);

		// --- actions ---
		el.createEl("h3", { text: "Actions" });
		new Setting(el).setName("Sync now").addButton((b) => b.setButtonText("Sync now").onClick(() => p.syncNow(true)));
		new Setting(el)
			.setName("Resync from scratch")
			.setDesc("Re-checks every file against the server. Use after turning on new sync options. Nothing is deleted.")
			.addButton((b) =>
				b.setButtonText("Resync").onClick(async () => {
					if (!p.engine) return;
					await p.engine.resetState();
					p.syncNow(true);
				}),
			);
		new Setting(el)
			.setName("Update the plugin from the server automatically")
			.addToggle((t) =>
				t.setValue(p.settings.autoUpdate).onChange(async (v) => {
					p.settings.autoUpdate = v;
					await p.saveSettings();
				}),
			)
			.addButton((b) => b.setButtonText("Check now").onClick(() => p.checkPluginUpdate(true)));
		new Setting(el)
			.setName("Plugin update repo")
			.setDesc("GitHub repo to check for new plugin versions, as owner/name or its address. Leave empty to update only from the server.")
			.addText((t) =>
				t.setPlaceholder("freedomcommunications/advanced-vault-sync").setValue(p.settings.updateRepo).onChange(async (v) => {
					if (v.trim() && !parseRepo(v)) return;
					p.settings.updateRepo = v.trim() ? parseRepo(v)! : "";
					await p.saveSettings();
				}),
			);
		new Setting(el).setName("Sync log").addButton((b) => b.setButtonText("Show").onClick(() => new LogModal(this.app, p).open()));
		this.dangerZone(el);
	}

	private dangerZone(el: HTMLElement) {
		const p = this.plugin;
		new Setting(el)
			.setName("Unregister this device")
			.setDesc("Deletes this device's keys and sync state here. Your notes stay. Also revoke it on the web page.")
			.addButton((b) =>
				b
					.setButtonText("Unregister")
					.setWarning()
					.onClick(async () => {
						await p.unregister();
						this.display();
					}),
			);
	}
}

// ---------- modals ----------

class FingerprintModal extends Modal {
	constructor(app: App, private url: string, private fp: string, private onTrust: () => void) {
		super(app);
	}
	onOpen() {
		const c = this.contentEl;
		c.createEl("h3", { text: "Trust this server?" });
		c.createEl("p", { text: `Server: ${this.url}` });
		c.createEl("p", { text: "Its master key fingerprint is:" });
		c.createEl("pre", { cls: "avs-fp", text: this.fp });
		c.createEl("p", { text: "Check it matches the fingerprint at the bottom of the server's dashboard page. This device will only trust this key from now on." });
		new Setting(c)
			.addButton((b) =>
				b
					.setButtonText("It matches — trust it")
					.setCta()
					.onClick(() => {
						this.close();
						this.onTrust();
					}),
			)
			.addButton((b) => b.setButtonText("Cancel").onClick(() => this.close()));
	}
	onClose() {
		this.contentEl.empty();
	}
}

class RecoveryShowModal extends Modal {
	private saved = false;
	constructor(app: App, private text: string, private done: () => void) {
		super(app);
	}
	onOpen() {
		const c = this.contentEl;
		c.createEl("h3", { text: "Save this vault's recovery key" });
		c.createEl("p", {
			text: "This key can unlock the vault if no other device is around to share its key. It's shown only once and the server can't show it again. Store it outside this vault, for example in a password manager.",
		});
		const pre = c.createEl("textarea", { cls: "avs-recovery" });
		pre.value = this.text;
		pre.readOnly = true;
		pre.rows = 5;
		new Setting(c).addButton((b) =>
			b.setButtonText("Copy").onClick(async () => {
				await navigator.clipboard.writeText(this.text);
				new Notice("Recovery key copied");
			}),
		);
		new Setting(c).setName("I've saved the recovery key somewhere safe").addToggle((t) => t.onChange((v) => (this.saved = v)));
		new Setting(c).addButton((b) =>
			b
				.setButtonText("Done")
				.setCta()
				.onClick(() => {
					if (!this.saved) {
						new Notice("Please save the recovery key first.");
						return;
					}
					this.close();
				}),
		);
	}
	onClose() {
		this.contentEl.empty();
		this.done();
	}
}

class RecoveryEnterModal extends Modal {
	private text = "";
	constructor(app: App, private plugin: AdvancedVaultSync) {
		super(app);
	}
	onOpen() {
		const c = this.contentEl;
		c.createEl("h3", { text: "Enter recovery key" });
		const ta = c.createEl("textarea", { cls: "avs-recovery" });
		ta.rows = 5;
		ta.placeholder = "AVSR1-…";
		ta.oninput = () => (this.text = ta.value);
		new Setting(c).addButton((b) =>
			b
				.setButtonText("Unlock")
				.setCta()
				.onClick(async () => {
					try {
						await this.plugin.useRecoveryKey(this.text);
						this.close();
					} catch (e) {
						new Notice((e as Error).message);
					}
				}),
		);
	}
	onClose() {
		this.contentEl.empty();
	}
}

class HistoryModal extends Modal {
	constructor(app: App, private plugin: AdvancedVaultSync, private file: TFile) {
		super(app);
	}
	async onOpen() {
		const c = this.contentEl;
		c.createEl("h3", { text: `Version history: ${this.file.name}` });
		const eng = this.plugin.engine!;
		try {
			const h = await eng.history(this.file.path);
			if (!h.entries.length) c.createEl("p", { text: "No saved versions on the server yet." });
			const list = c.createDiv({ cls: "avs-list" });
			const preview = c.createEl("pre", { cls: "avs-preview" });
			for (const e of h.entries) {
				const row = new Setting(list)
					.setName(`${new Date(e.time).toLocaleString()} — v${e.version}`)
					.setDesc(`${e.deleted ? "Deleted" : `${e.size} bytes`} · ${h.devices[e.device_id] ?? "unknown device"}`);
				if (e.deleted) continue;
				if (!e.chunks && e.size < 2_000_000) row.addButton((b) =>
					b.setButtonText("Preview").onClick(async () => {
						const data = await eng.readVersion(e);
						preview.setText(fromUtf8(data.slice(0, 20000)));
					}),
				);
				row.addButton((b) =>
					b.setButtonText("Restore").onClick(async () => {
						await eng.restoreVersion(this.file.path, e);
						new Notice(`Restored ${this.file.name} to the version from ${new Date(e.time).toLocaleString()}.`);
						this.close();
						this.plugin.syncNow(false);
					}),
				);
			}
		} catch (e) {
			c.createEl("p", { text: (e as Error).message });
		}
	}
	onClose() {
		this.contentEl.empty();
	}
}

class DeletedModal extends Modal {
	constructor(app: App, private plugin: AdvancedVaultSync) {
		super(app);
	}
	async onOpen() {
		const c = this.contentEl;
		c.createEl("h3", { text: "Restore deleted files" });
		const eng = this.plugin.engine!;
		try {
			const list = await eng.listDeleted();
			if (!list.length) c.createEl("p", { text: "No deleted files within the server's history window." });
			for (const d of list) {
				new Setting(c)
					.setName(d.path)
					.setDesc(`Deleted ${new Date(d.change.time).toLocaleString()} by ${d.by}`)
					.addButton((b) =>
						b.setButtonText("Restore").onClick(async () => {
							try {
								await eng.restoreDeleted(d.path, d.change);
								new Notice(`Restored ${d.path}`);
								b.setDisabled(true);
								this.plugin.syncNow(false);
							} catch (e) {
								new Notice((e as Error).message);
							}
						}),
					);
			}
		} catch (e) {
			c.createEl("p", { text: (e as Error).message });
		}
	}
	onClose() {
		this.contentEl.empty();
	}
}

class ConflictsModal extends FuzzySuggestModal<TFile> {
	getItems() {
		return this.app.vault.getFiles().filter((f) => f.basename.includes("(conflict, "));
	}
	getItemText(f: TFile) {
		return f.path;
	}
	onChooseItem(f: TFile) {
		this.app.workspace.getLeaf(true).openFile(f);
	}
}

class LogModal extends Modal {
	constructor(app: App, private plugin: AdvancedVaultSync) {
		super(app);
	}
	onOpen() {
		const c = this.contentEl;
		c.createEl("h3", { text: "Vault Sync" });
		c.createEl("p", { text: `Status: ${this.plugin.status.text}` });
		if (this.plugin.engine) c.createEl("p", { cls: "setting-item-description", text: `Vault: ${this.plugin.settings.vaultName} · key v${this.plugin.engine.keyVersion} · position ${this.plugin.engine.lastSeq}` });
		c.createEl("pre", { cls: "avs-log", text: this.plugin.logLines.slice(-200).join("\n") || "Nothing logged yet." });
	}
	onClose() {
		this.contentEl.empty();
	}
}

class UpdateModal extends Modal {
	constructor(app: App, private plugin: AdvancedVaultSync, private offer: UpdateOffer) {
		super(app);
	}
	onOpen() {
		const c = this.contentEl;
		const from = this.offer.source === "server" ? "your server" : `GitHub (${this.plugin.settings.updateRepo})`;
		c.createEl("h3", { text: "Vault Sync update" });
		c.createEl("p", { text: `Version ${this.offer.version} is available from ${from}. You have ${this.plugin.manifest.version}.` });
		new Setting(c)
			.addButton((b) =>
				b
					.setButtonText("Update now")
					.setCta()
					.onClick(async () => {
						b.setDisabled(true);
						try {
							await this.plugin.installUpdate(this.offer);
							new Notice(`Vault Sync updated to ${this.offer.version}.`);
							this.close();
						} catch (e) {
							new Notice(`Update failed: ${(e as Error).message}`);
							b.setDisabled(false);
						}
					}),
			)
			.addButton((b) => b.setButtonText("Later").onClick(() => this.close()));
	}
	onClose() {
		this.contentEl.empty();
	}
}
