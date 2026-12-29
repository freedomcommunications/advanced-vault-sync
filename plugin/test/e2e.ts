// End-to-end test: real server, real sync engine, simulated devices and admin.
// Run: AVS_URL=http://127.0.0.1:8790 AVS_DATA=/tmp/avstest/data node test/e2e.cjs
import { Api, HttpFn } from "../src/api";
import { generateDeviceKeys, sign, fromUtf8, utf8 } from "../src/crypto";
import { SyncEngine, VaultFS, SyncOptions } from "../src/engine";
import { MemoryKV } from "../src/kv";
import * as fs from "node:fs";
import * as path from "node:path";
import { execSync, spawn } from "node:child_process";

const URL = process.env.AVS_URL ?? "http://127.0.0.1:8790";
const DATA = process.env.AVS_DATA ?? "/tmp/avstest/data";
const ADMIN = process.env.AVS_ADMIN ?? "dylan";
const ADMIN_PW = process.env.AVS_ADMIN_PW ?? "adminpassword1";

const BIN = process.env.AVS_BIN; // set to restart the server during the test
const CONFIG = process.env.AVS_CONFIG ?? "/tmp/avstest/config.json";
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

let failures = 0;
function check(cond: boolean, msg: string) {
	console.log(`${cond ? "  ok  " : "  FAIL"} ${msg}`);
	if (!cond) failures++;
}

const http: HttpFn = async (req) => {
	const r = await fetch(req.url, { method: req.method, headers: req.headers, body: req.body });
	const buf = await r.arrayBuffer();
	return { status: r.status, text: new TextDecoder().decode(buf), arrayBuffer: buf };
};

class MemFS implements VaultFS {
	files = new Map<string, { data: Uint8Array; mtime: number }>();
	trashed: string[] = [];
	private clock = Date.now();
	async list() {
		return [...this.files.keys()];
	}
	async stat(p: string) {
		const f = this.files.get(p);
		return f ? { mtime: f.mtime, size: f.data.length } : null;
	}
	async read(p: string) {
		return this.files.get(p)!.data;
	}
	async write(p: string, d: Uint8Array) {
		this.files.set(p, { data: new Uint8Array(d), mtime: (this.clock += 1000) });
	}
	async trash(p: string) {
		this.files.delete(p);
		this.trashed.push(p);
	}
	async readRange(p: string, start: number, len: number) {
		return this.files.get(p)!.data.slice(start, start + len);
	}
	async openWriter(p: string) {
		const parts: Uint8Array[] = [];
		return {
			write: async (d: Uint8Array) => {
				parts.push(d.slice());
			},
			close: async () => {
				const all = new Uint8Array(parts.reduce((n, x) => n + x.length, 0));
				let o = 0;
				for (const x of parts) {
					all.set(x, o);
					o += x.length;
				}
				await this.write(p, all);
			},
			abort: async () => {},
		};
	}
	async rename(from: string, to: string) {
		const f = this.files.get(from)!;
		this.files.delete(from);
		this.files.set(to, { data: f.data, mtime: (this.clock += 1000) });
	}
	async remove(p: string) {
		this.files.delete(p);
	}
	tmpPath(name: string) {
		return ".obsidian/plugins/advanced-vault-sync/tmp/" + name;
	}
	text(p: string) {
		const f = this.files.get(p);
		return f ? fromUtf8(f.data) : undefined;
	}
	put(p: string, s: string) {
		return this.write(p, utf8(s));
	}
}

const baseOpts = (): SyncOptions => ({
	configDir: ".obsidian",
	pluginId: "advanced-vault-sync",
	syncSettings: true,
	syncThemes: false,
	syncSnippets: false,
	syncPlugins: false,
	excluded: ["Private"],
	maxFileMB: 100,
});

// ---- admin via the web page ----

class Admin {
	cookie = "";
	async login() {
		const r = await fetch(URL + "/login", {
			method: "POST",
			body: new URLSearchParams({ username: ADMIN, password: ADMIN_PW }),
			redirect: "manual",
		});
		this.cookie = (r.headers.get("set-cookie") ?? "").split(";")[0];
		if (!this.cookie.startsWith("avs_session=")) throw new Error("admin login failed");
	}
	async page(p: string) {
		const r = await fetch(URL + p, { headers: { cookie: this.cookie } });
		return r.text();
	}
	async csrf() {
		const html = await this.page("/settings");
		return /name="csrf" value="([0-9a-f]+)"/.exec(html)![1];
	}
	async post(p: string, form: Record<string, string>) {
		const r = await fetch(URL + p, {
			method: "POST",
			headers: { cookie: this.cookie, "content-type": "application/x-www-form-urlencoded" },
			body: new URLSearchParams({ ...form, csrf: await this.csrf() }),
			redirect: "manual",
		});
		const loc = decodeURIComponent((r.headers.get("location") ?? "").replace(/\+/g, " "));
		if (loc.includes("err=")) throw new Error(`admin ${p} ${form.action}: ${loc}`);
		return loc;
	}
	state() {
		return JSON.parse(fs.readFileSync(path.join(DATA, "state.json"), "utf8"));
	}
	userId(name: string) {
		return Object.values<any>(this.state().users).find((u) => u.username === name).id as string;
	}
	vaultId(name: string) {
		return Object.values<any>(this.state().vaults).find((v) => v.name === name).id as string;
	}
}

// ---- a simulated device ----

class Dev {
	kv = new MemoryKV();
	fs = new MemFS();
	api = new Api(http, URL);
	id = "";
	userId = "";
	keys!: Awaited<ReturnType<typeof generateDeviceKeys>>;
	engine!: SyncEngine;
	notices: string[] = [];
	maxMB = 100;
	constructor(public name: string) {}

	async register(user: string, pw: string) {
		const info = await this.api.info();
		await this.kv.set("master_pin", info.master_pub);
		this.keys = await generateDeviceKeys();
		const time = Date.now();
		const sig = await sign(this.keys.signPriv, `avs-register\n${user}\n${this.keys.signPub}\n${this.keys.ecdhPub}\n${time}`);
		const r = await this.api.register({ username: user, password: pw, device_name: this.name, os: "test", sign_pub: this.keys.signPub, ecdh_pub: this.keys.ecdhPub, plugin_version: "1.0.0", time, sig });
		this.id = r.device_id;
		this.userId = r.user_id;
		this.api.identity = { deviceId: this.id, signPriv: this.keys.signPriv };
	}

	async start(vaultId: string) {
		const d = await this.api.device();
		this.engine = new SyncEngine(
			this.api,
			this.kv,
			this.fs,
			{ id: this.id, userId: this.userId, name: this.name, signPriv: this.keys.signPriv, signPub: this.keys.signPub, ecdhPriv: this.keys.ecdhPriv, ecdhPub: this.keys.ecdhPub, approvalSig: d.approval_sig },
			vaultId,
			() => ({ ...baseOpts(), maxFileMB: this.maxMB }),
			{ notice: (m) => this.notices.push(m), status: () => {}, log: () => {} },
		);
		await this.api.join(vaultId);
	}

	sync() {
		return this.engine.sync().catch(() => {});
	}

	/** Syncs until a file shows up (the server hands out keys a moment after approval). */
	async syncUntil(file: string, tries = 15) {
		for (let i = 0; i < tries; i++) {
			await this.sync();
			if (this.fs.files.has(file)) return true;
			await sleep(400);
		}
		return false;
	}
}

async function restartServer() {
	execSync("pkill -f '[a]vs-server serve' || true");
	await sleep(500);
	spawn(BIN!, ["serve", "-config", CONFIG], { detached: true, stdio: "ignore" }).unref();
	for (let i = 0; i < 30; i++) {
		try {
			if ((await fetch(URL + "/api/v1/info")).ok) return;
		} catch {
			/* not up yet */
		}
		await sleep(200);
	}
	throw new Error("server didn't come back");
}

async function main() {
	const admin = new Admin();
	await admin.login();
	console.log("admin web page");
	await admin.post("/users", { action: "create", username: "reader", password: "readerpassword1", role: "user" });
	await admin.post("/vaults", { action: "create", name: "Notes" });
	const vault = admin.vaultId("Notes");
	await admin.post("/vaults", { action: "access", id: vault, user: admin.userId(ADMIN), mode: "rw" });
	await admin.post("/vaults", { action: "access", id: vault, user: admin.userId("reader"), mode: "ro" });
	check(true, "created user, vault, and access through the web page");

	console.log("registration and approval");
	const A = new Dev("Laptop");
	await A.register(ADMIN, ADMIN_PW);
	check((await A.api.device()).status === "pending", "new device starts as pending");
	let blocked = false;
	try {
		await A.api.vaults();
	} catch {
		blocked = true;
	}
	check(blocked, "pending device can't list vaults");
	let badPw = false;
	try {
		await new Dev("x").register(ADMIN, "wrong-password");
	} catch {
		badPw = true;
	}
	check(badPw, "wrong password is refused");
	await admin.post("/devices", { action: "approve", id: A.id });
	await A.start(vault);

	console.log("first device sets up the vault");
	const recovery = await A.engine.initVault();
	check(recovery.startsWith("AVSR1-"), "recovery key shown");
	await A.fs.put("Welcome.md", "# Welcome\n\nline one\nline two\nline three\n");
	await A.fs.put("Projects/Plan.md", "secret plan: alpha bravo charlie\n");
	await A.fs.put("Private/diary.md", "never synced\n");
	await A.fs.put(".obsidian/app.json", '{"theme":"dark"}');
	await A.fs.put(".obsidian/workspace.json", "{}");
	await A.fs.write("img/pic.png", new Uint8Array([137, 80, 78, 71, 1, 2, 3]));
	await A.sync();

	console.log("second device gets the key from the server, with the first one off");
	const B = new Dev("Mac mini");
	await B.register(ADMIN, ADMIN_PW);
	await admin.post("/devices", { action: "approve", id: B.id });
	await B.start(vault);
	check(await B.syncUntil("Welcome.md"), "B got the vault key from the server's escrow (A never synced again)");
	check(B.fs.text("Welcome.md") === A.fs.text("Welcome.md"), "note synced to B");
	check(B.fs.text("Projects/Plan.md") === "secret plan: alpha bravo charlie\n", "nested note synced");
	check(B.fs.files.get("img/pic.png")?.data.length === 7, "binary file synced");
	check(B.fs.text(".obsidian/app.json") === '{"theme":"dark"}', "settings file synced");
	check(!B.fs.files.has("Private/diary.md"), "excluded folder not synced");
	check(!B.fs.files.has(".obsidian/workspace.json"), "workspace.json not synced");

	console.log("server can't read anything");
	const all: string[] = [];
	const walk = (d: string) => {
		for (const f of fs.readdirSync(d)) {
			const p = path.join(d, f);
			if (fs.statSync(p).isDirectory()) walk(p);
			else all.push(fs.readFileSync(p).toString("latin1"));
		}
	};
	walk(DATA);
	const blob = all.join("\n");
	check(!blob.includes("secret plan") && !blob.includes("alpha bravo"), "note text not on the server");
	check(!blob.includes("Plan.md") && !blob.includes("Projects") && !blob.includes("Welcome"), "file and folder names not on the server");

	console.log("edits on both sides merge");
	await A.fs.put("Welcome.md", "# Welcome (edited on A)\n\nline one\nline two\nline three\n");
	await B.fs.put("Welcome.md", "# Welcome\n\nline one\nline two\nline three changed on B\n");
	await A.sync();
	await B.sync();
	await A.sync();
	const merged = "# Welcome (edited on A)\n\nline one\nline two\nline three changed on B\n";
	check(B.fs.text("Welcome.md") === merged, "B has the merged note");
	check(A.fs.text("Welcome.md") === merged, "A has the merged note");

	console.log("same line edited on both sides makes a conflict copy");
	await A.fs.put("Projects/Plan.md", "plan from A\n");
	await B.fs.put("Projects/Plan.md", "plan from B\n");
	await A.sync();
	await B.sync();
	await A.sync();
	const conflictB = [...B.fs.files.keys()].find((p) => p.startsWith("Projects/Plan (conflict, Laptop"));
	check(B.fs.text("Projects/Plan.md") === "plan from B\n", "B keeps its own text");
	check(!!conflictB && B.fs.text(conflictB) === "plan from A\n", "A's version saved as a conflict copy on B");
	check(A.fs.text("Projects/Plan.md") === "plan from B\n" && !!conflictB && A.fs.text(conflictB) === "plan from A\n", "A ends up with the same two files");

	console.log("conflict the pull didn't bring in (the 'Sync error: conflict' case)");
	await A.fs.put("Lost.md", "from A\n");
	await A.sync();
	await B.fs.put("Lost.md", "from B\n");
	(B.engine as any).state.lastSeq = 1e9; // B never saw A's change to Lost.md
	await B.sync();
	check(B.engine.lastError === "", `B syncs without an error (got: "${B.engine.lastError}")`);
	const lostCopy = [...B.fs.files.keys()].find((p) => p.startsWith("Lost (conflict"));
	check(B.fs.text("Lost.md") === "from B\n" && !!lostCopy && B.fs.text(lostCopy) === "from A\n", "B keeps its text and saves A's as a conflict copy");
	(B.engine as any).state.lastSeq = 0;
	await B.sync();
	await A.sync();
	check(A.fs.text("Lost.md") === "from B\n", "A gets B's version");

	console.log("big files go in encrypted pieces");
	const MB = 1024 * 1024;
	const big = new Uint8Array(20 * MB + 123);
	for (let i = 0; i < big.length; i += 65536) globalThis.crypto.getRandomValues(big.subarray(i, Math.min(i + 65536, big.length)));
	big.set(utf8("BIG-FILE-SECRET-MARKER"), 5 * MB);
	await A.fs.write("Videos/big.bin", big);
	await A.sync();
	await B.sync();
	const same = (x?: Uint8Array, y?: Uint8Array) => !!x && !!y && x.length === y.length && x.every((v, i) => v === y[i]);
	check(same(B.fs.files.get("Videos/big.bin")?.data, big), "20 MB file arrived intact on B");
	const head = Object.values<any>((await A.api.changes(vault, 0)).changes).reverse().find((c: any) => c.size > 20 * MB);
	check(!!head?.chunks && JSON.parse(head.chunks).length === 3, "it was sent as 3 encrypted pieces");
	const serverBytes = (() => {
		const parts: Buffer[] = [];
		const walk = (d: string) => {
			for (const f of fs.readdirSync(d)) {
				const p2 = path.join(d, f);
				if (fs.statSync(p2).isDirectory()) walk(p2);
				else parts.push(fs.readFileSync(p2));
			}
		};
		walk(DATA);
		return Buffer.concat(parts);
	})();
	check(!serverBytes.includes("BIG-FILE-SECRET-MARKER"), "big file's contents aren't readable on the server");
	const edited = big.slice();
	edited.set(utf8("edited on B"), 15 * MB);
	await B.fs.write("Videos/big.bin", edited);
	await B.sync();
	await A.sync();
	check(same(A.fs.files.get("Videos/big.bin")?.data, edited), "an edit to the big file reached A");
	const h1 = await A.engine.history("Videos/big.bin");
	await A.engine.restoreVersion("Videos/big.bin", h1.entries[h1.entries.length - 1]);
	check(same(A.fs.files.get("Videos/big.bin")?.data, big), "the first version of the big file restored from history");
	await A.sync();
	await B.sync();
	check(same(B.fs.files.get("Videos/big.bin")?.data, big), "the restore synced to B");
	const vA = big.slice();
	vA.set(utf8("A was here"), 1 * MB);
	const vB = big.slice();
	vB.set(utf8("B was here"), 1 * MB);
	await A.fs.write("Videos/big.bin", vA);
	await B.fs.write("Videos/big.bin", vB);
	await A.sync();
	await B.sync();
	await A.sync();
	const bigCopy = [...B.fs.files.keys()].find((p2) => p2.startsWith("Videos/big (conflict"));
	check(same(B.fs.files.get("Videos/big.bin")?.data, vB) || same(B.fs.files.get("Videos/big.bin")?.data, vA), "both edited the big file: one version is in place");
	check(!!bigCopy || same(A.fs.files.get("Videos/big.bin")?.data, B.fs.files.get("Videos/big.bin")?.data), "the other is kept, nothing lost");
	const small = new Dev("Small phone");
	small.maxMB = 10;
	await small.register(ADMIN, ADMIN_PW);
	await admin.post("/devices", { action: "approve", id: small.id });
	await small.start(vault);
	await small.syncUntil("Welcome.md");
	check(!small.fs.files.has("Videos/big.bin") && small.engine.lastError === "", "a device with a 10 MB limit skips the big file without an error");
	A.fs.files.delete("Videos/big.bin");
	await A.sync();
	await B.sync();
	check(!B.fs.files.has("Videos/big.bin"), "deleting the big file reached B");
	const delBig = (await B.engine.listDeleted()).find((d) => d.path === "Videos/big.bin")!;
	await B.engine.restoreDeleted(delBig.path, delBig.change);
	check(B.fs.files.get("Videos/big.bin")?.data.length === big.length, "the deleted big file restored");
	for (const p2 of [...B.fs.files.keys()].filter((x) => x.startsWith("Videos/"))) B.fs.files.delete(p2);
	await B.sync();
	await A.sync();

	console.log("rename and delete");
	A.fs.files.set("Renamed.md", A.fs.files.get("Welcome.md")!);
	A.fs.files.delete("Welcome.md");
	await A.sync();
	await B.sync();
	check(!B.fs.files.has("Welcome.md") && B.fs.text("Renamed.md") === merged, "rename reached B");
	check(B.fs.trashed.includes("Welcome.md"), "old name went to B's trash");

	console.log("history and restore");
	const del = await B.engine.listDeleted();
	check(del.some((d) => d.path === "Welcome.md"), "deleted file listed");
	const w = del.find((d) => d.path === "Welcome.md")!;
	await B.engine.restoreDeleted(w.path, w.change);
	await B.sync();
	await A.sync();
	check(A.fs.text("Welcome.md") === merged, "restored file is back on A");
	const hist = await A.engine.history("Projects/Plan.md");
	check(hist.entries.length >= 3, `history has ${hist.entries.length} versions`);
	const first = hist.entries[hist.entries.length - 1];
	check(fromUtf8(await A.engine.readVersion(first)) === "secret plan: alpha bravo charlie\n", "oldest version readable");

	console.log("read-only user");
	const R = new Dev("Reader PC");
	await R.register("reader", "readerpassword1");
	await admin.post("/devices", { action: "approve", id: R.id });
	await R.start(vault);
	await R.sync();
	await A.sync();
	await R.sync();
	check(R.fs.text("Renamed.md") === merged, "read-only device received notes");
	await R.fs.put("Renamed.md", "reader scribbles\n");
	await R.sync();
	await A.sync();
	check(A.fs.text("Renamed.md") === merged, "read-only edits never reach others");

	console.log("revoke B: vault gets a new key");
	await admin.post("/devices", { action: "revoke", id: B.id });
	let refused = false;
	try {
		await B.api.changes(vault, 0);
	} catch {
		refused = true;
	}
	check(refused, "revoked device is refused");
	await A.sync();
	check(A.engine.keyVersion === 2, "the vault key was rolled to v2 (by the server)");
	await A.fs.put("After.md", "written after revoke\n");
	await A.sync();
	await R.sync();
	check(R.fs.text("After.md") === "written after revoke\n", "remaining device got key v2 and the new note");

	console.log("server restart locks the escrow until an admin unlocks it");
	if (BIN) {
		await restartServer();
		const D = new Dev("LattePanda");
		await D.register(ADMIN, ADMIN_PW);
		await admin.post("/devices", { action: "approve", id: D.id });
		await D.start(vault);
		check(!(await D.syncUntil("After.md", 3)), "after a restart, a new device waits while keys are locked");
		check((await admin.page("/")).includes("Vault keys are locked"), "web page shows the locked banner");
		await admin.post("/keys", { action: "unlock", password: ADMIN_PW, back: "/" });
		check(await D.syncUntil("After.md"), "after unlocking on the web page, the new device gets its key");
		check(!(await admin.page("/")).includes("Vault keys are locked"), "banner gone after unlocking");
	} else {
		console.log("  (skipped: set AVS_BIN to test a restart)");
	}

	console.log("new device unlocks with the recovery key");
	const C = new Dev("Windows VM");
	await C.register(ADMIN, ADMIN_PW);
	await admin.post("/devices", { action: "approve", id: C.id });
	await C.start(vault);
	const n = await C.engine.useRecoveryKey(recovery);
	check(n === 2, "recovery key unlocked both key versions");
	await C.sync();
	check(C.fs.text("After.md") === "written after revoke\n" && C.fs.text("Welcome.md") === merged, "C has everything");
	let wrong = false;
	try {
		await C.engine.useRecoveryKey("AVSR1-bm90LWEta2V5");
	} catch {
		wrong = true;
	}
	check(wrong, "a bad recovery key is refused");

	console.log("master key roll");
	await admin.post("/keys", { action: "roll" });
	await C.fs.put("PostRoll.md", "after master roll\n");
	await C.sync();
	await A.sync();
	check(A.fs.text("PostRoll.md") === "after master roll\n", "devices follow a rolled master key");

	console.log("tampering");
	const st = admin.state();
	check(Object.values<any>(st.devices).every((d) => !JSON.stringify(d).includes("BEGIN")), "no private keys in server state");
	check(!!st.escrow && Object.keys(st.escrow.seals).length >= 1 && !JSON.stringify(st.escrow).includes("PRIVATE"), "escrow key stored only sealed with the admin password");
	let replay = false;
	try {
		await A.api.put(vault, "0".repeat(64), { base_version: 0, key_version: 2, hash: "", deleted: true, enc_path: "x", blob: "", sig: "AAAA" });
	} catch {
		replay = true;
	}
	check(replay, "a change with a bad signature is refused");

	console.log(failures ? `\n${failures} FAILED` : "\nall passed");
	process.exit(failures ? 1 : 0);
}

main().catch((e) => {
	console.error(e);
	process.exit(1);
});
