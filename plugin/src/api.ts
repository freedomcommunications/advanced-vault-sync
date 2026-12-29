import { signRequest, b64 } from "./crypto";

export interface HttpRequest {
	url: string;
	method: string;
	headers: Record<string, string>;
	body?: string | ArrayBuffer;
}

export interface HttpResponse {
	status: number;
	text: string;
	arrayBuffer: ArrayBuffer;
}

export type HttpFn = (req: HttpRequest) => Promise<HttpResponse>;

export interface Identity {
	deviceId: string;
	signPriv: CryptoKey;
}

export class ApiError extends Error {
	constructor(
		readonly status: number,
		message: string,
		readonly data?: any,
	) {
		super(message);
	}
}

export interface Change {
	seq: number;
	file_id: string;
	version: number;
	hash: string;
	size: number;
	deleted: boolean;
	key_version: number;
	device_id: string;
	enc_path: string;
	chunks?: string; // big files: JSON list [{h, s}] of encrypted pieces
	sig: string;
	time: string;
}

export interface WrapRec {
	version: number;
	recipient: string;
	wrap: string;
	by: string;
}

export interface Member {
	device_id: string;
	user_id: string;
	name: string;
	sign_pub: string;
	ecdh_pub: string;
	approval_sig: string;
	has: number[];
}

export class Api {
	identity: Identity | null = null;
	pluginVersion = "";

	constructor(
		private http: HttpFn,
		public baseUrl: string,
	) {
		this.baseUrl = baseUrl.replace(/\/+$/, "");
	}

	private async send(method: string, path: string, body?: unknown, signed = true): Promise<HttpResponse> {
		const raw = body instanceof Uint8Array ? body : null;
		const bodyStr = raw ? raw : body === undefined ? "" : JSON.stringify(body);
		const headers: Record<string, string> = {};
		if (raw) headers["Content-Type"] = "application/octet-stream";
		else if (bodyStr) headers["Content-Type"] = "application/json";
		if (signed) {
			if (!this.identity) throw new Error("this device isn't registered");
			const s = await signRequest(this.identity.signPriv, method, path, bodyStr);
			headers["X-AVS-Device"] = this.identity.deviceId;
			headers["X-AVS-Time"] = s.ts;
			headers["X-AVS-Nonce"] = s.nonce;
			headers["X-AVS-Sig"] = s.sig;
			if (this.pluginVersion) headers["X-AVS-Plugin"] = this.pluginVersion;
		}
		let res: HttpResponse;
		try {
			const payload = raw ? (raw.buffer.slice(raw.byteOffset, raw.byteOffset + raw.byteLength) as ArrayBuffer) : (bodyStr as string) || undefined;
			res = await this.http({ url: this.baseUrl + path, method, headers, body: payload });
		} catch (e) {
			throw new ApiError(0, `can't reach the server (${(e as Error).message})`);
		}
		if (res.status >= 400) {
			let data: any;
			try {
				data = JSON.parse(res.text);
			} catch {
				/* not json */
			}
			throw new ApiError(res.status, data?.error ?? `server answered ${res.status}`, data);
		}
		return res;
	}

	private async json<T>(method: string, path: string, body?: unknown, signed = true): Promise<T> {
		const r = await this.send(method, path, body, signed);
		return JSON.parse(r.text) as T;
	}

	info() {
		return this.json<{ name: string; version: string; master_pub: string; fingerprint: string; chain: any[]; time: number }>(
			"GET",
			"/api/v1/info",
			undefined,
			false,
		);
	}

	register(body: Record<string, unknown>) {
		return this.json<{ device_id: string; user_id: string; status: string; master_pub: string }>(
			"POST",
			"/api/v1/register",
			body,
			false,
		);
	}

	device() {
		return this.json<{ id: string; user_id: string; name: string; status: string; status_reason: string; approval_sig: string; vault_id: string }>(
			"GET",
			"/api/v1/device",
		);
	}

	vaults() {
		return this.json<{ vaults: { id: string; name: string; mode: string; initialized: boolean; key_version: number }[] }>(
			"GET",
			"/api/v1/vaults",
		);
	}

	join(vaultId: string) {
		return this.json("POST", `/api/v1/vaults/${vaultId}/join`, {});
	}

	init(vaultId: string, recoveryPub: string, wraps: { recipient: string; version: number; wrap: string }[]) {
		return this.json("POST", `/api/v1/vaults/${vaultId}/init`, { recovery_pub: recoveryPub, wraps });
	}

	keys(vaultId: string) {
		return this.json<{
			initialized: boolean;
			key_version: number;
			rotation_needed: boolean;
			recovery_pub: string;
			wraps: WrapRec[];
			recovery_wraps: WrapRec[];
			escrow_pub: string;
			escrow_sig: string;
		}>("GET", `/api/v1/vaults/${vaultId}/keys`);
	}

	members(vaultId: string) {
		return this.json<{
			key_version: number;
			rotation_needed: boolean;
			recovery_pub: string;
			recovery_has: number[];
			members: Member[];
			master_chain: any[];
			escrow_pub: string;
			escrow_sig: string;
			escrow_has: number[];
		}>("GET", `/api/v1/vaults/${vaultId}/members`);
	}

	postKeys(vaultId: string, keyVersion: number, wraps: { recipient: string; version: number; wrap: string }[]) {
		return this.json<{ ok: boolean; added: number }>("POST", `/api/v1/vaults/${vaultId}/keys`, {
			key_version: keyVersion,
			wraps,
		});
	}

	changes(vaultId: string, since: number, limit = 500) {
		return this.json<{ changes: Change[]; latest: number; devices?: Record<string, string> }>(
			"GET",
			`/api/v1/vaults/${vaultId}/changes?since=${since}&limit=${limit}`,
		);
	}

	wait(vaultId: string, since: number) {
		return this.json<{ latest: number }>("GET", `/api/v1/vaults/${vaultId}/wait?since=${since}`);
	}

	putChunk(vaultId: string, hash: string, data: Uint8Array) {
		return this.json<{ ok: boolean }>("PUT", `/api/v1/vaults/${vaultId}/chunks/${hash}`, data);
	}

	put(
		vaultId: string,
		fileId: string,
		body: { base_version: number; key_version: number; hash: string; deleted: boolean; enc_path: string; blob: string; chunks?: string; sig: string },
	) {
		return this.json<{ seq: number; version: number }>("PUT", `/api/v1/vaults/${vaultId}/files/${fileId}`, body);
	}

	async blob(vaultId: string, hash: string): Promise<Uint8Array> {
		const r = await this.send("GET", `/api/v1/vaults/${vaultId}/blobs/${hash}`);
		return new Uint8Array(r.arrayBuffer);
	}

	history(vaultId: string, fileId: string) {
		return this.json<{ history: Change[]; devices: Record<string, string> }>(
			"GET",
			`/api/v1/vaults/${vaultId}/files/${fileId}/history`,
		);
	}

	deleted(vaultId: string) {
		return this.json<{ deleted: Change[]; devices: Record<string, string> }>("GET", `/api/v1/vaults/${vaultId}/deleted`);
	}

	pluginManifest() {
		return this.json<{ version: string; files: Record<string, string> }>("GET", "/api/v1/plugin/manifest");
	}

	async pluginFile(name: string): Promise<Uint8Array> {
		const r = await this.send("GET", `/api/v1/plugin/files/${name}`);
		return new Uint8Array(r.arrayBuffer);
	}
}

export { b64 };
