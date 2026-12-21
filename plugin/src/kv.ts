// Small key-value store. In Obsidian it's IndexedDB, which keeps CryptoKey objects
// (including non-extractable private keys) and stays out of the vault folder, so
// nothing here is ever synced.

export interface KV {
	get<T>(key: string): Promise<T | undefined>;
	set(key: string, value: unknown): Promise<void>;
	del(key: string): Promise<void>;
	delPrefix(prefix: string): Promise<void>;
}

export class MemoryKV implements KV {
	m = new Map<string, unknown>();
	async get<T>(k: string) {
		return this.m.get(k) as T | undefined;
	}
	async set(k: string, v: unknown) {
		this.m.set(k, v);
	}
	async del(k: string) {
		this.m.delete(k);
	}
	async delPrefix(p: string) {
		for (const k of [...this.m.keys()]) if (k.startsWith(p)) this.m.delete(k);
	}
}

export class IdbKV implements KV {
	private db: Promise<IDBDatabase>;

	constructor(private prefix: string) {
		this.db = new Promise((resolve, reject) => {
			const req = indexedDB.open("advanced-vault-sync", 1);
			req.onupgradeneeded = () => req.result.createObjectStore("kv");
			req.onsuccess = () => resolve(req.result);
			req.onerror = () => reject(req.error);
		});
	}

	private async tx<T>(mode: IDBTransactionMode, fn: (s: IDBObjectStore) => IDBRequest<T> | void): Promise<T | undefined> {
		const db = await this.db;
		return new Promise((resolve, reject) => {
			const t = db.transaction("kv", mode);
			const r = fn(t.objectStore("kv"));
			t.oncomplete = () => resolve(r ? (r.result as T) : undefined);
			t.onerror = () => reject(t.error);
			t.onabort = () => reject(t.error);
		});
	}

	get<T>(k: string) {
		return this.tx<T>("readonly", (s) => s.get(this.prefix + k) as IDBRequest<T>);
	}
	async set(k: string, v: unknown) {
		await this.tx("readwrite", (s) => {
			s.put(v, this.prefix + k);
		});
	}
	async del(k: string) {
		await this.tx("readwrite", (s) => {
			s.delete(this.prefix + k);
		});
	}
	async delPrefix(p: string) {
		const lo = this.prefix + p;
		await this.tx("readwrite", (s) => {
			s.delete(IDBKeyRange.bound(lo, lo + "\uffff"));
		});
	}
}
