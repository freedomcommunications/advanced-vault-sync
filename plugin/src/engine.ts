import { diff3Merge } from "node-diff3";
import { Api, ApiError, Change, Member } from "./api";
import {
	b64,
	changeMessage,
	newRecoveryKey,
	newVaultKey,
	parseRecoveryKey,
	sha256hex,
	sign,
	trustedMasterKeys,
	unb64,
	unwrapVaultKey,
	utf8,
	fromUtf8,
	VaultCrypto,
	verifyApproval,
	verifyEscrow,
	wrapVaultKey,
	WrapSender,
} from "./crypto";
import { KV } from "./kv";

// ---------- interfaces the plugin (or tests) provide ----------

export interface VaultFS {
	/** Every file in the vault, relative paths with "/" — including dot folders. */
	list(): Promise<string[]>;
	stat(path: string): Promise<{ mtime: number; size: number } | null>;
	read(path: string): Promise<Uint8Array>;
	/** Write a file, creating parent folders. */
	write(path: string, data: Uint8Array): Promise<void>;
	/** Move a file to the vault's .trash (or delete it). */
	trash(path: string): Promise<void>;
	/** Part of a file, for big files that are sent in pieces. */
	readRange(path: string, start: number, length: number): Promise<Uint8Array>;
	/** Write a file piece by piece (big downloads go to a temporary file first). */
	openWriter(path: string): Promise<{ write(d: Uint8Array): Promise<void>; close(): Promise<void>; abort(): Promise<void> }>;
	/** Move a file, replacing what's there and creating parent folders. */
	rename(from: string, to: string): Promise<void>;
	remove(path: string): Promise<void>;
	/** A place for temporary files that never syncs. */
	tmpPath(name: string): string;
}

export interface SyncOptions {
	configDir: string; // usually ".obsidian"
	pluginId: string;
	syncSettings: boolean;
	syncThemes: boolean;
	syncSnippets: boolean;
	syncPlugins: boolean;
	excluded: string[];
	maxFileMB: number;
}

export interface DeviceInfo {
	id: string;
	userId: string;
	name: string;
	signPriv: CryptoKey;
	signPub: string;
	ecdhPriv: CryptoKey;
	ecdhPub: string;
	approvalSig: string;
}

export interface EngineUI {
	notice(msg: string): void;
	status(s: Status): void;
	log(msg: string): void;
}

export type StatusKind = "synced" | "syncing" | "offline" | "conflict" | "error" | "waiting" | "readonly";
export interface Status {
	kind: StatusKind;
	text: string;
}

interface FileState {
	fileId: string;
	version: number;
	hash: string; // sha256 of the plain content last synced ("" = unknown)
	size: number;
	mtime: number;
}

interface SyncState {
	lastSeq: number;
	files: Record<string, FileState>;
}

class RetrySoon extends Error {}

const MERGEABLE = /\.(md|txt)$/i;
/** Files bigger than this are sent in encrypted pieces of this size and never held in memory whole. */
export const CHUNK = 8 * 1024 * 1024;
const MAX_BASE = 2 * 1024 * 1024;

export function conflictName(path: string, who: string, when: Date): string {
	const slash = path.lastIndexOf("/");
	const dir = slash >= 0 ? path.slice(0, slash + 1) : "";
	const file = path.slice(slash + 1);
	const dot = file.lastIndexOf(".");
	const stem = dot > 0 ? file.slice(0, dot) : file;
	const ext = dot > 0 ? file.slice(dot) : "";
	const p = (n: number) => String(n).padStart(2, "0");
	const stamp = `${when.getFullYear()}-${p(when.getMonth() + 1)}-${p(when.getDate())} ${p(when.getHours())}${p(when.getMinutes())}`;
	const safeWho = who.replace(/[\\/:*?"<>|]/g, "-");
	return `${dir}${stem} (conflict, ${safeWho}, ${stamp})${ext}`;
}

/** Three-way merge of text by lines. Returns null when both sides changed the same lines. */
export function mergeText(base: string, local: string, remote: string): string | null {
	const regions = diff3Merge(local.split("\n"), base.split("\n"), remote.split("\n"), { excludeFalseConflicts: true });
	const out: string[] = [];
	for (const r of regions) {
		if (r.ok) out.push(...r.ok);
		else return null;
	}
	return out.join("\n");
}

export class SyncEngine {
	vc: VaultCrypto | null = null;
	mode: "rw" | "ro" = "rw";
	vaultName = "";
	private state: SyncState = { lastSeq: 0, files: {} };
	private loaded = false;
	private running: Promise<void> | null = null;
	private again = false;
	private warnedBig = new Set<string>();
	private deviceNames: Record<string, string> = {};
	masterKeys: string[] | null = null;
	lastError = "";
	stopped = false;

	constructor(
		private api: Api,
		private kv: KV,
		private fs: VaultFS,
		private dev: DeviceInfo,
		readonly vaultId: string,
		private opts: () => SyncOptions,
		private ui: EngineUI,
	) {}

	// ---------- state ----------

	private async load() {
		if (this.loaded) return;
		const s = await this.kv.get<SyncState>(`state:${this.vaultId}`);
		if (s) this.state = s;
		const keys = (await this.kv.get<Record<number, Uint8Array>>(`vk:${this.vaultId}`)) ?? {};
		const m = new Map<number, Uint8Array>();
		for (const [v, k] of Object.entries(keys)) m.set(Number(v), new Uint8Array(k));
		this.vc = new VaultCrypto(this.vaultId, m);
		this.loaded = true;
	}

	private async saveState() {
		await this.kv.set(`state:${this.vaultId}`, this.state);
	}

	private async saveKeys() {
		const o: Record<number, Uint8Array> = {};
		for (const v of this.vc!.versions()) o[v] = this.vc!.rawKey(v)!;
		await this.kv.set(`vk:${this.vaultId}`, o);
	}

	async resetState() {
		await this.load();
		this.state = { lastSeq: 0, files: {} };
		await this.saveState();
		await this.kv.delPrefix(`base:${this.vaultId}:`);
	}

	get lastSeq() {
		return this.state.lastSeq;
	}

	knownPath(fileId: string): string | undefined {
		for (const [p, f] of Object.entries(this.state.files)) if (f.fileId === fileId) return p;
		return undefined;
	}

	// ---------- what syncs ----------

	included(path: string): boolean {
		const o = this.opts();
		const cfg = o.configDir;
		const parts = path.split("/");
		const name = parts[parts.length - 1];
		if (name === ".DS_Store" || name === "Thumbs.db" || name.endsWith(".avs-tmp")) return false;
		for (const ex of o.excluded) {
			const e = ex.replace(/^\/+|\/+$/g, "");
			if (e && (path === e || path.startsWith(e + "/"))) return false;
		}
		if (path.startsWith(cfg + "/")) {
			const rest = path.slice(cfg.length + 1);
			if (rest.startsWith(`plugins/${o.pluginId}/`)) return false;
			if (rest.startsWith("plugins/")) return o.syncPlugins;
			if (rest.startsWith("themes/")) return o.syncThemes;
			if (rest.startsWith("snippets/")) return o.syncSnippets;
			if (rest.includes("/")) return false;
			if (/^workspace.*\.json$/.test(rest)) return false;
			return o.syncSettings && rest.endsWith(".json");
		}
		if (parts[0].startsWith(".")) return false; // .trash, .git and other hidden folders
		return true;
	}

	// ---------- keys ----------

	private sender(): WrapSender {
		return {
			deviceId: this.dev.id,
			userId: this.dev.userId,
			signPub: this.dev.signPub,
			ecdhPub: this.dev.ecdhPub,
			approvalSig: this.dev.approvalSig,
			signPriv: this.dev.signPriv,
		};
	}

	/** Checks the server's master key chain against the key this device pinned, and follows rolls. */
	async refreshMasterKeys(): Promise<string[]> {
		const info = await this.api.info();
		const pinned = await this.kv.get<string>("master_pin");
		if (!pinned) throw new Error("no pinned server key; register again");
		const trusted = await trustedMasterKeys(info.chain, pinned);
		if (!trusted) {
			throw new Error("The server's master key changed in a way this device can't verify. Check the server, then register again.");
		}
		const latest = trusted[trusted.length - 1];
		if (latest !== pinned) {
			await this.kv.set("master_pin", latest);
			this.ui.log("Server master key was rolled; now trusting the new key.");
		}
		this.masterKeys = trusted;
		return trusted;
	}

	/** Creates the vault's first key and recovery key. Returns the recovery key text to show once. */
	async initVault(): Promise<string> {
		await this.load();
		const masters = await this.refreshMasterKeys();
		const k = await this.api.keys(this.vaultId);
		const key = newVaultKey();
		const rec = await newRecoveryKey();
		const wraps = [
			{ recipient: this.dev.id, version: 1, wrap: await wrapVaultKey(key, this.vaultId, 1, this.dev.id, this.dev.ecdhPub, this.sender()) },
			{ recipient: "recovery", version: 1, wrap: await wrapVaultKey(key, this.vaultId, 1, "recovery", rec.pub, this.sender()) },
		];
		if (await verifyEscrow(masters, k.escrow_pub, k.escrow_sig)) {
			wraps.push({ recipient: "escrow", version: 1, wrap: await wrapVaultKey(key, this.vaultId, 1, "escrow", k.escrow_pub, this.sender()) });
		}
		await this.api.init(this.vaultId, rec.pub, wraps);
		this.vc!.add(1, key);
		await this.saveKeys();
		return rec.text;
	}

	/** Unlocks every key version with the recovery key and records them for this device. */
	async useRecoveryKey(text: string): Promise<number> {
		await this.load();
		const masters = await this.refreshMasterKeys();
		const rec = await parseRecoveryKey(text);
		const k = await this.api.keys(this.vaultId);
		if (!k.initialized) throw new Error("this vault hasn't been set up yet");
		if (rec.pub !== k.recovery_pub) throw new Error("that recovery key belongs to a different vault");
		let n = 0;
		for (const w of k.recovery_wraps) {
			if (this.vc!.has(w.version)) continue;
			const key = await unwrapVaultKey(w.wrap, this.vaultId, w.version, "recovery", rec.priv, masters);
			this.vc!.add(w.version, key);
			n++;
		}
		await this.saveKeys();
		// record the keys for this device too, so they survive and can be shared on
		const wraps = [];
		for (const v of this.vc!.versions()) {
			wraps.push({ recipient: this.dev.id, version: v, wrap: await wrapVaultKey(this.vc!.rawKey(v)!, this.vaultId, v, this.dev.id, this.dev.ecdhPub, this.sender()) });
		}
		await this.api.postKeys(this.vaultId, k.key_version, wraps);
		return n;
	}

	/**
	 * Picks up wrapped keys for this device, shares keys with newly approved devices,
	 * and makes a new key version when the server asks for one. Returns false while
	 * this device has no usable key yet.
	 */
	async ensureKeys(): Promise<boolean> {
		await this.load();
		const masters = await this.refreshMasterKeys();
		const vlist = await this.api.vaults();
		const me = vlist.vaults.find((v) => v.id === this.vaultId);
		if (!me) throw new Error("this vault was deleted on the server, or you no longer have access");
		this.mode = me.mode === "ro" ? "ro" : "rw";
		this.vaultName = me.name;

		const k = await this.api.keys(this.vaultId);
		if (!k.initialized) {
			this.ui.status({ kind: "waiting", text: "Vault not set up yet" });
			return false;
		}
		let changed = false;
		for (const w of k.wraps) {
			if (this.vc!.has(w.version)) continue;
			try {
				const key = await unwrapVaultKey(w.wrap, this.vaultId, w.version, this.dev.id, this.dev.ecdhPriv, masters);
				this.vc!.add(w.version, key);
				changed = true;
			} catch (e) {
				this.ui.log(`Couldn't open vault key v${w.version}: ${(e as Error).message}`);
			}
		}
		if (changed) await this.saveKeys();
		if (!this.vc!.has(k.key_version) || !this.vc!.has(1)) {
			this.ui.status({ kind: "waiting", text: "Waiting for the vault key" });
			return false;
		}

		const m = await this.api.members(this.vaultId);
		const verified: Member[] = [];
		for (const mem of m.members) {
			if (await verifyApproval(masters, mem)) verified.push(mem);
			else this.ui.log(`Skipping ${mem.name}: its approval doesn't verify`);
		}

		// share keys with devices that are missing some, and with the server's escrow
		const wraps = [];
		const escrowOK = await verifyEscrow(masters, m.escrow_pub, m.escrow_sig);
		if (m.escrow_pub && !escrowOK) this.ui.log("The server's escrow key isn't signed by its master key; not sharing with it.");
		if (escrowOK) {
			for (const v of this.vc!.versions()) {
				if (v > m.key_version || m.escrow_has.includes(v)) continue;
				wraps.push({ recipient: "escrow", version: v, wrap: await wrapVaultKey(this.vc!.rawKey(v)!, this.vaultId, v, "escrow", m.escrow_pub, this.sender()) });
			}
		}
		for (const mem of verified) {
			if (mem.device_id === this.dev.id) continue;
			for (const v of this.vc!.versions()) {
				if (v > m.key_version || mem.has.includes(v)) continue;
				wraps.push({ recipient: mem.device_id, version: v, wrap: await wrapVaultKey(this.vc!.rawKey(v)!, this.vaultId, v, mem.device_id, mem.ecdh_pub, this.sender()) });
			}
		}
		if (wraps.length) {
			try {
				const r = await this.api.postKeys(this.vaultId, m.key_version, wraps);
				if (r.added) this.ui.log(`Shared the vault key with ${new Set(wraps.map((w) => w.recipient)).size} device(s).`);
			} catch (e) {
				this.ui.log(`Couldn't share keys: ${(e as Error).message}`);
			}
		}

		// key roll after a device or user was removed
		if (m.rotation_needed && verified.length === m.members.length) {
			const nv = m.key_version + 1;
			const key = newVaultKey();
			const rw = [];
			for (const mem of verified) {
				rw.push({ recipient: mem.device_id, version: nv, wrap: await wrapVaultKey(key, this.vaultId, nv, mem.device_id, mem.ecdh_pub, this.sender()) });
			}
			rw.push({ recipient: "recovery", version: nv, wrap: await wrapVaultKey(key, this.vaultId, nv, "recovery", m.recovery_pub, this.sender()) });
			if (escrowOK) rw.push({ recipient: "escrow", version: nv, wrap: await wrapVaultKey(key, this.vaultId, nv, "escrow", m.escrow_pub, this.sender()) });
			try {
				await this.api.postKeys(this.vaultId, nv, rw);
				this.vc!.add(nv, key);
				await this.saveKeys();
				this.ui.log(`Made vault key version ${nv} after a device was removed.`);
			} catch (e) {
				this.ui.log(`Key roll not accepted (another device may have done it): ${(e as Error).message}`);
			}
		}
		return true;
	}

	get keyVersion(): number {
		const v = this.vc?.versions() ?? [];
		return v.length ? v[v.length - 1] : 0;
	}

	// ---------- the sync cycle ----------

	/** Runs one sync; if one is already running, runs another right after it. */
	sync(): Promise<void> {
		if (this.running) {
			this.again = true;
			return this.running;
		}
		this.running = (async () => {
			try {
				do {
					this.again = false;
					await this.cycle();
				} while (this.again && !this.stopped);
			} finally {
				this.running = null;
			}
		})();
		return this.running;
	}

	private async cycle() {
		await this.load();
		this.ui.status({ kind: "syncing", text: "Syncing…" });
		try {
			if (!(await this.ensureKeys())) return;
			let conflicts = 0;
			for (let attempt = 0; attempt < 4; attempt++) {
				conflicts += await this.pull();
				try {
					await this.push();
					break;
				} catch (e) {
					if (!(e instanceof RetrySoon) || attempt === 3) throw e;
					if ((e as Error).message === "keys") await this.ensureKeys();
				}
			}
			await this.saveState();
			this.lastError = "";
			if (this.mode === "ro") this.ui.status({ kind: "readonly", text: "Synced (read-only)" });
			else if (conflicts) this.ui.status({ kind: "conflict", text: `Synced, ${conflicts} conflict copy(ies)` });
			else this.ui.status({ kind: "synced", text: "Synced" });
		} catch (e) {
			await this.saveState();
			const err = e as Error;
			this.lastError = err.message;
			if (err instanceof ApiError && err.status === 0) this.ui.status({ kind: "offline", text: "Server unreachable" });
			else this.ui.status({ kind: "error", text: err.message });
			this.ui.log("Sync error: " + err.message);
			throw e;
		}
	}

	private async readIfExists(path: string): Promise<Uint8Array | null> {
		const s = await this.fs.stat(path);
		if (!s) return null;
		return this.fs.read(path);
	}

	/** Content fingerprint: SHA-256 of the file, or for big files of its piece fingerprints, read piece by piece. */
	private async contentHash(path: string, size: number): Promise<string> {
		if (size <= CHUNK) return sha256hex(await this.fs.read(path));
		const hs: string[] = [];
		for (let off = 0; off < size; off += CHUNK) hs.push(await sha256hex(await this.fs.readRange(path, off, Math.min(CHUNK, size - off))));
		return "c:" + (await sha256hex(hs.join("\n")));
	}

	/** What's on disk now. Unchanged files (same time and size as last sync) aren't read again. */
	private async localState(path: string, st: FileState | undefined) {
		const s = await this.fs.stat(path);
		if (!s) return { exists: false, hash: "", s: null };
		if (st && st.hash && st.mtime === s.mtime && st.size === s.size) return { exists: true, hash: st.hash, s };
		return { exists: true, hash: await this.contentHash(path, s.size), s };
	}

	/** Downloads a big file's pieces into a temporary file. Returns its content fingerprint. */
	private async fetchChunked(c: Change, tmp: string, label: string): Promise<string> {
		const vc = this.vc!;
		if ((await sha256hex(c.chunks!)) !== c.hash) throw new Error("chunk list doesn't match its hash");
		const refs = JSON.parse(c.chunks!) as { h: string; s: number }[];
		const w = await this.fs.openWriter(tmp);
		const hs: string[] = [];
		try {
			for (let i = 0; i < refs.length; i++) {
				this.ui.status({ kind: "syncing", text: `Downloading ${label} (${Math.floor((i / refs.length) * 100)}%)` });
				const blob = await this.api.blob(this.vaultId, refs[i].h);
				if ((await sha256hex(blob)) !== refs[i].h) throw new Error("downloaded data doesn't match its hash");
				const plain = await vc.decryptChunk(c.key_version, c.file_id, c.version, i, refs.length, blob);
				hs.push(await sha256hex(plain));
				await w.write(plain);
			}
			await w.close();
		} catch (e) {
			await w.abort();
			throw e;
		}
		return "c:" + (await sha256hex(hs.join("\n")));
	}

	private async setBase(path: string, data: Uint8Array) {
		if (MERGEABLE.test(path) && data.length <= MAX_BASE) await this.kv.set(`base:${this.vaultId}:${path}`, fromUtf8(data));
	}

	private async writeTracked(path: string, data: Uint8Array, fileId: string, version: number) {
		await this.fs.write(path, data);
		const s = await this.fs.stat(path);
		this.state.files[path] = { fileId, version, hash: await sha256hex(data), size: s?.size ?? data.length, mtime: s?.mtime ?? 0 };
		await this.setBase(path, data);
	}

	private async freePath(name: string): Promise<string> {
		let p = name;
		for (let i = 2; await this.fs.stat(p); i++) {
			const dot = name.lastIndexOf(".");
			p = dot > name.lastIndexOf("/") ? `${name.slice(0, dot)} ${i}${name.slice(dot)}` : `${name} ${i}`;
		}
		return p;
	}

	/** Downloads changes from other devices. Returns the number of conflict copies made. */
	private async pull(): Promise<number> {
		const all: Change[] = [];
		let since = this.state.lastSeq;
		let latest = since;
		for (;;) {
			const r = await this.api.changes(this.vaultId, since, 500);
			if (r.devices) Object.assign(this.deviceNames, r.devices);
			latest = Math.max(latest, r.latest);
			if (!r.changes.length) break;
			all.push(...r.changes);
			since = r.changes[r.changes.length - 1].seq;
			if (since >= r.latest) break;
		}
		if (!all.length) {
			this.state.lastSeq = Math.max(this.state.lastSeq, latest);
			return 0;
		}
		// only the newest change per file matters
		const newest = new Map<string, Change>();
		for (const c of all) newest.set(c.file_id, c);
		let conflicts = 0;
		let n = 0;
		for (const c of all) {
			if (newest.get(c.file_id) !== c) continue;
			try {
				conflicts += await this.apply(c);
			} catch (e) {
				if (e instanceof ApiError || (e as Error).message.startsWith("missing key")) throw e;
				this.ui.log(`Couldn't apply change ${c.seq}: ${(e as Error).message}`);
			}
			if (++n % 50 === 0) await this.saveState();
		}
		this.state.lastSeq = Math.max(since, latest);
		await this.saveState();
		return conflicts;
	}

	private async apply(c: Change): Promise<number> {
		const vc = this.vc!;
		if (!vc.has(c.key_version)) throw new Error(`missing key version ${c.key_version}`);
		const path = await vc.decryptPath(c.key_version, c.file_id, c.enc_path);
		if (!this.included(path) || path.includes("..")) return 0;
		const st = this.state.files[path];
		if (st && st.version >= c.version) return 0;
		const who = this.deviceNames[c.device_id] ?? "another device";

		if (c.deleted) {
			const loc = await this.localState(path, st);
			const dirty = loc.exists && (!st || loc.hash !== st.hash);
			if (!loc.exists) {
				delete this.state.files[path];
			} else if (!dirty || this.mode === "ro") {
				if (dirty) await this.fs.rename(path, await this.freePath(conflictName(path, "edited here", new Date())));
				else await this.fs.trash(path);
				delete this.state.files[path];
				await this.kv.del(`base:${this.vaultId}:${path}`);
			} else {
				// edited here, deleted elsewhere: keep the edit, it gets pushed back
				this.state.files[path] = { fileId: c.file_id, version: c.version, hash: "", size: -1, mtime: -1 };
				this.ui.notice(`Kept your edited copy of ${path}; ${who} had deleted it.`);
			}
			return 0;
		}

		const max = this.opts().maxFileMB * 1024 * 1024;
		if (c.size > max) {
			if (!this.warnedBig.has(path)) this.ui.notice(`${path} is over this device's ${this.opts().maxFileMB} MB limit and won't download here.`);
			this.warnedBig.add(path);
			return 0;
		}
		if (c.chunks) return this.applyBig(c, path, st, who);

		const disk = await this.readIfExists(path);
		const diskHash = disk ? await sha256hex(disk) : "";
		const dirty = disk !== null && (!st || diskHash !== st.hash);

		const blob = await this.api.blob(this.vaultId, c.hash);
		if ((await sha256hex(blob)) !== c.hash) throw new Error("downloaded data doesn't match its hash");
		const plain = await vc.decryptFile(c.key_version, c.file_id, c.version, blob);
		const remoteHash = await sha256hex(plain);

		if (!disk || !dirty || diskHash === remoteHash) {
			if (!disk || diskHash !== remoteHash) await this.writeTracked(path, plain, c.file_id, c.version);
			else {
				const s = await this.fs.stat(path);
				this.state.files[path] = { fileId: c.file_id, version: c.version, hash: remoteHash, size: s!.size, mtime: s!.mtime };
				await this.setBase(path, plain);
			}
			return 0;
		}

		// both sides changed
		if (this.mode === "ro") {
			await this.fs.write(await this.freePath(conflictName(path, "edited here", new Date())), disk);
			await this.writeTracked(path, plain, c.file_id, c.version);
			return 1;
		}
		if (MERGEABLE.test(path) && disk.length <= MAX_BASE && plain.length <= MAX_BASE) {
			const base = (await this.kv.get<string>(`base:${this.vaultId}:${path}`)) ?? "";
			const merged = mergeText(base, fromUtf8(disk), fromUtf8(plain));
			if (merged !== null) {
				await this.fs.write(path, utf8(merged));
				this.state.files[path] = { fileId: c.file_id, version: c.version, hash: remoteHash, size: -1, mtime: -1 };
				await this.setBase(path, plain);
				this.ui.log(`Merged edits to ${path} from ${who}.`);
				return 0;
			}
			const cp = await this.freePath(conflictName(path, who, new Date(c.time)));
			await this.fs.write(cp, plain);
			this.state.files[path] = { fileId: c.file_id, version: c.version, hash: remoteHash, size: -1, mtime: -1 };
			await this.setBase(path, plain);
			this.ui.notice(`Conflict in ${path}: ${who}'s version saved as "${cp.split("/").pop()}".`);
			return 1;
		}
		// other files: newest wins; the losing local copy is kept as a conflict copy
		const s = await this.fs.stat(path);
		if (new Date(c.time).getTime() >= (s?.mtime ?? 0)) {
			const cp = await this.freePath(conflictName(path, "edited here", new Date(s?.mtime ?? Date.now())));
			await this.fs.write(cp, disk);
			await this.writeTracked(path, plain, c.file_id, c.version);
			this.ui.notice(`${path} changed on ${who}; your copy was saved as "${cp.split("/").pop()}".`);
			return 1;
		}
		// ours is newer: theirs stays in version history, ours gets pushed over it
		this.state.files[path] = { fileId: c.file_id, version: c.version, hash: remoteHash, size: -1, mtime: -1 };
		return 0;
	}

	/** A big file from another device: streamed to a temporary file, then moved into place. */
	private async applyBig(c: Change, path: string, st: FileState | undefined, who: string): Promise<number> {
		const loc = await this.localState(path, st);
		const dirty = loc.exists && (!st || loc.hash !== st.hash);
		const tmp = this.fs.tmpPath(`${c.file_id}-${c.version}.part`);
		const remoteHash = await this.fetchChunked(c, tmp, path.split("/").pop()!);
		const track = async () => {
			const s = await this.fs.stat(path);
			this.state.files[path] = { fileId: c.file_id, version: c.version, hash: remoteHash, size: s!.size, mtime: s!.mtime };
		};
		if (!loc.exists || !dirty || loc.hash === remoteHash) {
			if (loc.exists && loc.hash === remoteHash) await this.fs.remove(tmp);
			else await this.fs.rename(tmp, path);
			await track();
			return 0;
		}
		// both sides changed: newest wins, the other stays (as a conflict copy, or in the server's history)
		if (this.mode !== "ro" && loc.s!.mtime > new Date(c.time).getTime()) {
			await this.fs.remove(tmp);
			this.state.files[path] = { fileId: c.file_id, version: c.version, hash: remoteHash, size: -1, mtime: -1 };
			return 0;
		}
		const cp = await this.freePath(conflictName(path, "edited here", new Date(loc.s!.mtime)));
		await this.fs.rename(path, cp);
		await this.fs.rename(tmp, path);
		await track();
		this.ui.notice(`${path} changed on ${who}; your copy was saved as "${cp.split("/").pop()}".`);
		return 1;
	}

	/** Uploads local changes. A clash on one file is settled on its own and never stops the rest. */
	private async push() {
		if (this.mode === "ro") return;
		const o = this.opts();
		const files = (await this.fs.list()).filter((p) => this.included(p));
		const onDisk = new Set(files);
		for (const path of files) {
			const s = await this.fs.stat(path);
			if (!s) continue;
			const st = this.state.files[path];
			if (st && st.mtime === s.mtime && st.size === s.size) continue;
			if (s.size > o.maxFileMB * 1024 * 1024) {
				if (!this.warnedBig.has(path)) this.ui.notice(`${path} is over ${o.maxFileMB} MB and won't sync.`);
				this.warnedBig.add(path);
				continue;
			}
			const data = s.size > CHUNK ? null : await this.fs.read(path);
			const h = data ? await sha256hex(data) : await this.contentHash(path, s.size);
			if (st && st.hash === h) {
				st.mtime = s.mtime;
				st.size = s.size;
				continue;
			}
			await this.pushFile(path, data, st?.version ?? 0, false, s);
		}
		for (const path of Object.keys(this.state.files)) {
			if (onDisk.has(path) || !this.included(path)) continue;
			const st = this.state.files[path];
			await this.pushFile(path, null, st.version, true, null);
		}
	}

	/**
	 * Uploads one file. If the server already has a newer version, that version
	 * (sent back with the refusal) is brought in first — merged, or kept as a
	 * conflict copy — and the upload is tried again.
	 */
	private async pushFile(path: string, data: Uint8Array | null, base: number, deleted: boolean, s: { mtime: number; size: number } | null) {
		for (let attempt = 0; attempt < 4; attempt++) {
			const res = await this.upload(path, data, base, deleted, s);
			if (res.ok) return;
			const head = res.head;
			if (!head) {
				// the server has no such file (e.g. its history was pruned): start it fresh
				if (deleted) {
					delete this.state.files[path];
					return;
				}
				base = 0;
				continue;
			}
			if (deleted && head.deleted) {
				delete this.state.files[path];
				return;
			}
			try {
				await this.apply(head);
			} catch (e) {
				if (e instanceof ApiError) throw e;
				this.ui.log(`Couldn't bring in the server's version of ${path}: ${(e as Error).message}`);
				return;
			}
			const st = this.state.files[path];
			const now = await this.fs.stat(path);
			if (!now) {
				if (st) delete this.state.files[path];
				return; // it was deleted on the server and that won
			}
			if (deleted) return; // an edit elsewhere beats a delete here: the file is back
			const d = now.size > CHUNK ? null : await this.fs.read(path);
			const dh = d ? await sha256hex(d) : await this.contentHash(path, now.size);
			if (st && dh === st.hash) {
				st.mtime = now.mtime;
				st.size = now.size;
				return; // the server's version is what we have now
			}
			data = d;
			s = now;
			base = st?.version ?? head.version;
		}
		this.ui.log(`${path} kept changing on the server while uploading; will try again next sync.`);
	}

	private async upload(
		path: string,
		data: Uint8Array | null,
		base: number,
		deleted: boolean,
		s: { mtime: number; size: number } | null,
	): Promise<{ ok: boolean; head?: Change | null }> {
		const vc = this.vc!;
		const kv = this.keyVersion;
		const fileId = await vc.fileId(path);
		const version = base + 1;
		const encPath = await vc.encryptPath(kv, fileId, path);
		let blob: Uint8Array | null = null;
		let hash = "";
		let chunks = "";
		let plainHash = "";
		if (data) {
			blob = await vc.encryptFile(kv, fileId, version, data);
			hash = await sha256hex(blob);
			plainHash = await sha256hex(data);
		} else if (!deleted) {
			// big file: encrypt and send it piece by piece, then commit the list of pieces
			const n = Math.ceil(s!.size / CHUNK);
			const refs: { h: string; s: number }[] = [];
			const hs: string[] = [];
			const label = path.split("/").pop()!;
			for (let i = 0; i < n; i++) {
				this.ui.status({ kind: "syncing", text: `Uploading ${label} (${Math.floor((i / n) * 100)}%)` });
				const want = Math.min(CHUNK, s!.size - i * CHUNK);
				const plain = await this.fs.readRange(path, i * CHUNK, want);
				if (plain.length !== want) throw new Error(`${path} changed while it was uploading`);
				hs.push(await sha256hex(plain));
				const enc = await vc.encryptChunk(kv, fileId, version, i, n, plain);
				const h = await sha256hex(enc);
				await this.api.putChunk(this.vaultId, h, enc);
				refs.push({ h, s: enc.length });
			}
			chunks = JSON.stringify(refs);
			hash = await sha256hex(chunks);
			plainHash = "c:" + (await sha256hex(hs.join("\n")));
		}
		const sig = await sign(this.dev.signPriv, await changeMessage(this.vaultId, fileId, version, hash, deleted, kv, encPath));
		try {
			const r = await this.api.put(this.vaultId, fileId, {
				base_version: base,
				key_version: kv,
				hash,
				deleted,
				enc_path: encPath,
				blob: blob ? b64(blob) : "",
				chunks: chunks || undefined,
				sig,
			});
			if (deleted) {
				delete this.state.files[path];
				await this.kv.del(`base:${this.vaultId}:${path}`);
			} else {
				this.state.files[path] = { fileId, version: r.version, hash: plainHash, size: s!.size, mtime: s!.mtime };
				if (data) await this.setBase(path, data);
			}
			return { ok: true };
		} catch (e) {
			if (e instanceof ApiError && e.status === 409) {
				if (e.message.includes("key version")) throw new RetrySoon("keys");
				return { ok: false, head: (e.data?.head as Change | null) ?? null };
			}
			if (e instanceof ApiError && e.status === 413) {
				this.ui.notice(`${path}: ${e.message}`);
				return { ok: true };
			}
			throw e;
		}
	}

	// ---------- history and restore ----------

	async history(path: string) {
		await this.load();
		const fileId = this.state.files[path]?.fileId ?? (await this.vc!.fileId(path));
		const r = await this.api.history(this.vaultId, fileId);
		return { fileId, entries: r.history, devices: r.devices };
	}

	/** A saved version's content, for previews (small files only). */
	async readVersion(c: Change): Promise<Uint8Array> {
		if (c.chunks) throw new Error("too big to preview; restore it instead");
		const blob = await this.api.blob(this.vaultId, c.hash);
		return this.vc!.decryptFile(c.key_version, c.file_id, c.version, blob);
	}

	/** Writes a saved version to a path; big files are streamed. */
	private async downloadTo(c: Change, path: string) {
		if (!c.chunks) {
			await this.fs.write(path, await this.readVersion(c));
			return;
		}
		const tmp = this.fs.tmpPath(`${c.file_id}-${c.version}.part`);
		await this.fetchChunked(c, tmp, path.split("/").pop()!);
		await this.fs.rename(tmp, path);
	}

	async restoreVersion(path: string, c: Change) {
		await this.downloadTo(c, path);
	}

	async listDeleted(): Promise<{ path: string; change: Change; by: string }[]> {
		await this.load();
		const r = await this.api.deleted(this.vaultId);
		const out = [];
		for (const c of r.deleted) {
			try {
				const path = await this.vc!.decryptPath(c.key_version, c.file_id, c.enc_path);
				if (!(await this.fs.stat(path))) out.push({ path, change: c, by: r.devices[c.device_id] ?? "unknown device" });
			} catch {
				/* key we don't have */
			}
		}
		return out;
	}

	async restoreDeleted(path: string, tomb: Change) {
		const h = await this.api.history(this.vaultId, tomb.file_id);
		const last = h.history.find((x) => !x.deleted);
		if (!last) throw new Error("no saved version of that file is left on the server");
		this.state.files[path] = { fileId: tomb.file_id, version: tomb.version, hash: "", size: -1, mtime: -1 };
		await this.downloadTo(last, path);
		await this.saveState();
	}
}

export { unb64 };
