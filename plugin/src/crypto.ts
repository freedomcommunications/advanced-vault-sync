// All crypto uses WebCrypto only (no Node modules), so the same code can run on
// Obsidian mobile in v2.
//
// Formats shared with the server:
//  - public keys: base64 of the raw uncompressed P-256 point (65 bytes)
//  - signatures: ECDSA P-256 / SHA-256, base64 of r||s (64 bytes)

const subtle = globalThis.crypto.subtle;
const enc = new TextEncoder();
const dec = new TextDecoder();

// ---------- encoding ----------

export function b64(buf: ArrayBuffer | Uint8Array): string {
	const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
	let s = "";
	const chunk = 0x8000;
	for (let i = 0; i < bytes.length; i += chunk) {
		s += String.fromCharCode(...bytes.subarray(i, i + chunk));
	}
	return btoa(s);
}

export function unb64(s: string): Uint8Array {
	const bin = atob(s);
	const out = new Uint8Array(bin.length);
	for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
	return out;
}

export function b64url(buf: Uint8Array): string {
	return b64(buf).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function unb64url(s: string): Uint8Array {
	s = s.replace(/-/g, "+").replace(/_/g, "/");
	while (s.length % 4) s += "=";
	return unb64(s);
}

export function hex(buf: ArrayBuffer | Uint8Array): string {
	const bytes = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
	let s = "";
	for (const b of bytes) s += b.toString(16).padStart(2, "0");
	return s;
}

export function utf8(s: string): Uint8Array {
	return enc.encode(s);
}

export function fromUtf8(b: ArrayBuffer | Uint8Array): string {
	return dec.decode(b);
}

export function randomBytes(n: number): Uint8Array {
	const b = new Uint8Array(n);
	globalThis.crypto.getRandomValues(b);
	return b;
}

function concat(...parts: Uint8Array[]): Uint8Array {
	const n = parts.reduce((a, p) => a + p.length, 0);
	const out = new Uint8Array(n);
	let o = 0;
	for (const p of parts) {
		out.set(p, o);
		o += p.length;
	}
	return out;
}

export async function sha256hex(data: ArrayBuffer | Uint8Array | string): Promise<string> {
	const bytes = typeof data === "string" ? utf8(data) : data;
	return hex(await subtle.digest("SHA-256", bytes));
}

export async function fingerprint(pubB64: string): Promise<string> {
	const h = new Uint8Array(await subtle.digest("SHA-256", unb64(pubB64)));
	const x = hex(h.subarray(0, 16)).toUpperCase();
	return x.match(/.{4}/g)!.join(" ");
}

// ---------- device keys ----------

export interface DeviceKeys {
	signPriv: CryptoKey; // non-extractable
	signPub: string;
	ecdhPriv: CryptoKey; // non-extractable
	ecdhPub: string;
}

const ECDSA = { name: "ECDSA", namedCurve: "P-256" } as const;
const ECDH = { name: "ECDH", namedCurve: "P-256" } as const;
const SIGN = { name: "ECDSA", hash: "SHA-256" } as const;

export async function generateDeviceKeys(): Promise<DeviceKeys> {
	const s = (await subtle.generateKey(ECDSA, false, ["sign", "verify"])) as CryptoKeyPair;
	const e = (await subtle.generateKey(ECDH, false, ["deriveBits"])) as CryptoKeyPair;
	return {
		signPriv: s.privateKey,
		signPub: b64(await subtle.exportKey("raw", s.publicKey)),
		ecdhPriv: e.privateKey,
		ecdhPub: b64(await subtle.exportKey("raw", e.publicKey)),
	};
}

export async function sign(priv: CryptoKey, msg: string): Promise<string> {
	return b64(await subtle.sign(SIGN, priv, utf8(msg)));
}

export async function verify(pubB64: string, msg: string, sigB64: string): Promise<boolean> {
	try {
		const pub = await subtle.importKey("raw", unb64(pubB64), ECDSA, false, ["verify"]);
		return await subtle.verify(SIGN, pub, unb64(sigB64), utf8(msg));
	} catch {
		return false;
	}
}

// ---------- master key chain ----------

export interface ChainLink {
	pub: string;
	prev_sig?: string;
	created: string;
}

/**
 * Returns the master public keys that can be trusted: the pinned key and every
 * later key, each signed by the one before. Earlier keys are not trusted.
 * Returns null if the pinned key isn't in the chain or a link is broken.
 */
export async function trustedMasterKeys(chain: ChainLink[], pinned: string): Promise<string[] | null> {
	const i = chain.findIndex((c) => c.pub === pinned);
	if (i < 0) return null;
	const out = [pinned];
	for (let j = i + 1; j < chain.length; j++) {
		const ok = await verify(chain[j - 1].pub, "avs-roll\n" + chain[j].pub, chain[j].prev_sig ?? "");
		if (!ok) return null;
		out.push(chain[j].pub);
	}
	return out;
}

/** Checks the server's escrow key is signed by a trusted master key. */
export async function verifyEscrow(masterKeys: string[], pub: string, sig: string): Promise<boolean> {
	if (!pub || !sig) return false;
	for (const k of masterKeys) if (await verify(k, "avs-escrow\n" + pub, sig)) return true;
	return false;
}

export function approvalMessage(deviceId: string, userId: string, signPub: string, ecdhPub: string): string {
	return `avs-approve\n${deviceId}\n${userId}\n${signPub}\n${ecdhPub}`;
}

export async function verifyApproval(
	masterKeys: string[],
	d: { device_id: string; user_id: string; sign_pub: string; ecdh_pub: string; approval_sig: string },
): Promise<boolean> {
	if (!d.approval_sig) return false;
	const msg = approvalMessage(d.device_id, d.user_id, d.sign_pub, d.ecdh_pub);
	for (const k of masterKeys) {
		if (await verify(k, msg, d.approval_sig)) return true;
	}
	return false;
}

// ---------- vault keys ----------

/** A vault key version: 32 random bytes. Kept only on devices. */
export function newVaultKey(): Uint8Array {
	return randomBytes(32);
}

async function hkdf(ikm: Uint8Array, salt: Uint8Array, info: string, usage: "aes" | "hmac"): Promise<CryptoKey> {
	const base = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
	const params = { name: "HKDF", hash: "SHA-256", salt, info: utf8(info) };
	if (usage === "aes") {
		return subtle.deriveKey(params, base, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
	}
	return subtle.deriveKey(params, base, { name: "HMAC", hash: "SHA-256", length: 256 }, false, ["sign"]);
}

export class VaultCrypto {
	private fileKeys = new Map<number, CryptoKey>();
	private pathKey: CryptoKey | null = null;

	constructor(
		readonly vaultId: string,
		private raw: Map<number, Uint8Array>,
	) {}

	has(version: number): boolean {
		return this.raw.has(version);
	}

	versions(): number[] {
		return [...this.raw.keys()].sort((a, b) => a - b);
	}

	rawKey(version: number): Uint8Array | undefined {
		return this.raw.get(version);
	}

	add(version: number, key: Uint8Array) {
		this.raw.set(version, key);
	}

	private async fileKey(v: number): Promise<CryptoKey> {
		let k = this.fileKeys.get(v);
		if (!k) {
			const raw = this.raw.get(v);
			if (!raw) throw new Error(`missing vault key version ${v}`);
			k = await hkdf(raw, new Uint8Array(0), "avs-file", "aes");
			this.fileKeys.set(v, k);
		}
		return k;
	}

	/** File IDs come from key version 1 so they stay the same after key rolls. */
	async fileId(path: string): Promise<string> {
		if (!this.pathKey) {
			const raw = this.raw.get(1);
			if (!raw) throw new Error("missing vault key version 1");
			this.pathKey = await hkdf(raw, new Uint8Array(0), "avs-path-id", "hmac");
		}
		return hex(await subtle.sign("HMAC", this.pathKey, utf8(path)));
	}

	private async seal(v: number, data: Uint8Array, aad: string): Promise<Uint8Array> {
		const iv = randomBytes(12);
		const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: utf8(aad) }, await this.fileKey(v), data);
		return concat(iv, new Uint8Array(ct));
	}

	private async open(v: number, blob: Uint8Array, aad: string): Promise<Uint8Array> {
		if (blob.length < 28) throw new Error("ciphertext too short");
		const pt = await subtle.decrypt(
			{ name: "AES-GCM", iv: blob.subarray(0, 12), additionalData: utf8(aad) },
			await this.fileKey(v),
			blob.subarray(12),
		);
		return new Uint8Array(pt);
	}

	async encryptPath(v: number, fileId: string, path: string): Promise<string> {
		return b64(await this.seal(v, utf8(path), `avs-path\n${this.vaultId}\n${fileId}`));
	}

	async decryptPath(v: number, fileId: string, encPath: string): Promise<string> {
		return fromUtf8(await this.open(v, unb64(encPath), `avs-path\n${this.vaultId}\n${fileId}`));
	}

	async encryptFile(v: number, fileId: string, version: number, data: Uint8Array): Promise<Uint8Array> {
		return this.seal(v, data, `avs-blob\n${this.vaultId}\n${fileId}\n${version}`);
	}

	async decryptFile(v: number, fileId: string, version: number, blob: Uint8Array): Promise<Uint8Array> {
		return this.open(v, blob, `avs-blob\n${this.vaultId}\n${fileId}\n${version}`);
	}

	/** One piece of a big file. The index and the piece count are sealed in, so pieces can't be reordered or dropped. */
	async encryptChunk(v: number, fileId: string, version: number, index: number, count: number, data: Uint8Array): Promise<Uint8Array> {
		return this.seal(v, data, `avs-chunk\n${this.vaultId}\n${fileId}\n${version}\n${index}\n${count}`);
	}

	async decryptChunk(v: number, fileId: string, version: number, index: number, count: number, blob: Uint8Array): Promise<Uint8Array> {
		return this.open(v, blob, `avs-chunk\n${this.vaultId}\n${fileId}\n${version}\n${index}\n${count}`);
	}
}

// ---------- wrapping a vault key for one recipient ----------

export interface WrapSender {
	deviceId: string;
	userId: string;
	signPub: string;
	ecdhPub: string;
	approvalSig: string;
	signPriv: CryptoKey;
}

export interface WrapBlob {
	epk: string;
	iv: string;
	ct: string;
	by: string;
	by_user: string;
	by_sign_pub: string;
	by_ecdh_pub: string;
	by_approval: string;
	sig: string;
}

function wrapInfo(vaultId: string, version: number, recipient: string): string {
	return `avs-wrap\n${vaultId}\n${version}\n${recipient}`;
}

function wrapSigMsg(vaultId: string, version: number, recipient: string, w: { epk: string; iv: string; ct: string }) {
	return `avs-wrap-sig\n${vaultId}\n${version}\n${recipient}\n${w.epk}\n${w.iv}\n${w.ct}`;
}

/** Encrypt a vault key to a recipient's ECDH public key (ephemeral ECDH + HKDF + AES-GCM), signed by the sender. */
export async function wrapVaultKey(
	key: Uint8Array,
	vaultId: string,
	version: number,
	recipient: string,
	recipientEcdhPub: string,
	sender: WrapSender,
): Promise<string> {
	const eph = (await subtle.generateKey(ECDH, true, ["deriveBits"])) as CryptoKeyPair;
	const rpub = await subtle.importKey("raw", unb64(recipientEcdhPub), ECDH, false, []);
	const shared = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: rpub }, eph.privateKey, 256));
	const epkRaw = new Uint8Array(await subtle.exportKey("raw", eph.publicKey));
	const kek = await hkdf(shared, epkRaw, wrapInfo(vaultId, version, recipient), "aes");
	const iv = randomBytes(12);
	const ct = new Uint8Array(await subtle.encrypt({ name: "AES-GCM", iv }, kek, key));
	const part = { epk: b64(epkRaw), iv: b64(iv), ct: b64(ct) };
	const blob: WrapBlob = {
		...part,
		by: sender.deviceId,
		by_user: sender.userId,
		by_sign_pub: sender.signPub,
		by_ecdh_pub: sender.ecdhPub,
		by_approval: sender.approvalSig,
		sig: await sign(sender.signPriv, wrapSigMsg(vaultId, version, recipient, part)),
	};
	return JSON.stringify(blob);
}

/**
 * Decrypt a wrapped vault key. When masterKeys is given, the sender's approval and
 * signature are checked first, so the server can't slip in a key of its own making
 * without a valid master-key approval.
 */
export async function unwrapVaultKey(
	wrapJson: string,
	vaultId: string,
	version: number,
	recipient: string,
	myEcdhPriv: CryptoKey,
	masterKeys: string[] | null,
): Promise<Uint8Array> {
	const w = JSON.parse(wrapJson) as WrapBlob;
	if (masterKeys && w.by === "server") {
		// handed over by the server from its key escrow: signed with its master key
		if (!masterKeys.includes(w.by_sign_pub) || !(await verify(w.by_sign_pub, wrapSigMsg(vaultId, version, recipient, w), w.sig))) {
			throw new Error("vault key from the server isn't signed by its master key");
		}
	} else if (masterKeys) {
		const approved = await verifyApproval(masterKeys, {
			device_id: w.by,
			user_id: w.by_user,
			sign_pub: w.by_sign_pub,
			ecdh_pub: w.by_ecdh_pub,
			approval_sig: w.by_approval,
		});
		if (!approved) throw new Error("vault key came from a device without a valid approval");
		if (!(await verify(w.by_sign_pub, wrapSigMsg(vaultId, version, recipient, w), w.sig))) {
			throw new Error("vault key signature is invalid");
		}
	}
	const epk = await subtle.importKey("raw", unb64(w.epk), ECDH, false, []);
	const shared = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: epk }, myEcdhPriv, 256));
	const kek = await hkdf(shared, unb64(w.epk), wrapInfo(vaultId, version, recipient), "aes");
	const key = new Uint8Array(await subtle.decrypt({ name: "AES-GCM", iv: unb64(w.iv) }, kek, unb64(w.ct)));
	if (key.length !== 32) throw new Error("bad vault key length");
	return key;
}

// ---------- recovery key ----------

const RECOVERY_PREFIX = "AVSR1-";

/** A recovery key is an ECDH key pair. The private half is shown to the user once, as text. */
export async function newRecoveryKey(): Promise<{ text: string; pub: string; priv: CryptoKey }> {
	const kp = (await subtle.generateKey(ECDH, true, ["deriveBits"])) as CryptoKeyPair;
	const pkcs8 = new Uint8Array(await subtle.exportKey("pkcs8", kp.privateKey));
	return {
		text: RECOVERY_PREFIX + b64url(pkcs8),
		pub: b64(await subtle.exportKey("raw", kp.publicKey)),
		priv: kp.privateKey,
	};
}

export async function parseRecoveryKey(text: string): Promise<{ priv: CryptoKey; pub: string }> {
	const t = text.replace(/\s+/g, "");
	if (!t.startsWith(RECOVERY_PREFIX)) throw new Error("that doesn't look like a recovery key (it starts with AVSR1-)");
	const pkcs8 = unb64url(t.slice(RECOVERY_PREFIX.length));
	const priv = await subtle.importKey("pkcs8", pkcs8, ECDH, true, ["deriveBits"]);
	const jwk = await subtle.exportKey("jwk", priv);
	delete jwk.d;
	jwk.key_ops = [];
	const pubKey = await subtle.importKey("jwk", jwk, ECDH, true, []);
	return { priv, pub: b64(await subtle.exportKey("raw", pubKey)) };
}

// ---------- request signing ----------

export async function signRequest(
	priv: CryptoKey,
	method: string,
	pathWithQuery: string,
	body: string | Uint8Array,
): Promise<{ ts: string; nonce: string; sig: string }> {
	const ts = String(Date.now());
	const nonce = hex(randomBytes(16));
	const msg = `avs-req\n${method}\n${pathWithQuery}\n${ts}\n${nonce}\n${await sha256hex(body)}`;
	return { ts, nonce, sig: await sign(priv, msg) };
}

export async function changeMessage(
	vaultId: string,
	fileId: string,
	version: number,
	hash: string,
	deleted: boolean,
	keyVersion: number,
	encPath: string,
): Promise<string> {
	return `avs-change\n${vaultId}\n${fileId}\n${version}\n${hash}\n${deleted ? "1" : "0"}\n${keyVersion}\n${await sha256hex(encPath)}`;
}
