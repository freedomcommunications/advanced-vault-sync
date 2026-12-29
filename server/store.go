package main

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

// ---- persistent model ----

type User struct {
	ID       string    `json:"id"`
	Username string    `json:"username"`
	PwHash   string    `json:"pw_hash"`
	Role     string    `json:"role"` // "admin" or "user"
	Disabled bool      `json:"disabled"`
	Created  time.Time `json:"created"`
}

type Wrap struct {
	Version   int       `json:"version"`
	Recipient string    `json:"recipient"` // device ID or "recovery"
	Wrap      string    `json:"wrap"`      // JSON blob made by the sending device
	By        string    `json:"by"`        // device ID that made it
	Created   time.Time `json:"created"`
}

type Vault struct {
	ID             string            `json:"id"`
	Name           string            `json:"name"`
	Created        time.Time         `json:"created"`
	Access         map[string]string `json:"access"` // userID -> "rw" | "ro"
	Initialized    bool              `json:"initialized"`
	KeyVersion     int               `json:"key_version"`
	RotationNeeded bool              `json:"rotation_needed"`
	RecoveryPub    string            `json:"recovery_pub"`
	Wraps          []Wrap            `json:"wraps"`
}

type Device struct {
	ID            string    `json:"id"`
	UserID        string    `json:"user_id"`
	Name          string    `json:"name"`
	OS            string    `json:"os"`
	SignPub       string    `json:"sign_pub"`
	ECDHPub       string    `json:"ecdh_pub"`
	Status        string    `json:"status"` // pending | approved | denied | revoked
	StatusReason  string    `json:"status_reason,omitempty"`
	ApprovalSig   string    `json:"approval_sig,omitempty"`
	VaultID       string    `json:"vault_id,omitempty"`
	PluginVersion string    `json:"plugin_version"`
	IP            string    `json:"ip"`
	Created       time.Time `json:"created"`
	LastSeen      time.Time `json:"last_seen"`
}

type Session struct {
	Token   string    `json:"token"`
	UserID  string    `json:"user_id"`
	CSRF    string    `json:"csrf"`
	Expires time.Time `json:"expires"`
}

type Settings struct {
	RetentionDays  int    `json:"retention_days"`
	MaxFileMB      int    `json:"max_file_mb"`
	SettingsRev    int    `json:"settings_rev"`
	InactivityDays int    `json:"inactivity_days"`
	GitHubRepo     string `json:"github_repo"`
	GitHubToken    string `json:"github_token"`
}

type AuditEntry struct {
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Action string    `json:"action"`
	Detail string    `json:"detail"`
}

type State struct {
	Users    map[string]*User    `json:"users"`
	Vaults   map[string]*Vault   `json:"vaults"`
	Devices  map[string]*Device  `json:"devices"`
	Sessions map[string]*Session `json:"sessions"`
	Settings Settings            `json:"settings"`
	Audit    []AuditEntry        `json:"audit"`
	Escrow   *Escrow             `json:"escrow,omitempty"`
}

// Change is one entry in a vault's change log. The server can't read EncPath or the blob.
type Change struct {
	Seq        int64     `json:"seq"`
	FileID     string    `json:"file_id"`
	Version    int       `json:"version"`
	Hash       string    `json:"hash"`
	Size       int64     `json:"size"`
	Deleted    bool      `json:"deleted"`
	KeyVersion int       `json:"key_version"`
	DeviceID   string    `json:"device_id"`
	EncPath    string    `json:"enc_path"`
	Chunks     string    `json:"chunks,omitempty"` // big files: JSON list of encrypted pieces [{"h":hash,"s":size}]; Hash is its SHA-256
	Sig        string    `json:"sig"`
	Time       time.Time `json:"time"`
}

type ChunkRef struct {
	H string `json:"h"`
	S int64  `json:"s"`
}

// BlobHashes lists every stored blob a change needs.
func (c *Change) BlobHashes() []string {
	if c.Chunks == "" {
		if c.Hash == "" {
			return nil
		}
		return []string{c.Hash}
	}
	var refs []ChunkRef
	json.Unmarshal([]byte(c.Chunks), &refs)
	out := make([]string, 0, len(refs))
	for _, r := range refs {
		out = append(out, r.H)
	}
	return out
}

type vaultLog struct {
	entries []*Change
	heads   map[string]*Change
	nextSeq int64
	file    *os.File
	notify  chan struct{} // closed and replaced on every append
}

const maxAudit = 5000

const defaultMaxFileMB = 5120 // 5 GB

type Store struct {
	mu   sync.RWMutex
	dir  string
	S    State
	logs map[string]*vaultLog
}

func newID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func randToken(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func OpenStore(dir string) (*Store, error) {
	if err := os.MkdirAll(filepath.Join(dir, "vaults"), 0o700); err != nil {
		return nil, err
	}
	if err := os.MkdirAll(filepath.Join(dir, "blobs"), 0o700); err != nil {
		return nil, err
	}
	st := &Store{dir: dir, logs: map[string]*vaultLog{}}
	b, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err == nil {
		if err := json.Unmarshal(b, &st.S); err != nil {
			return nil, fmt.Errorf("state.json: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if st.S.Users == nil {
		st.S.Users = map[string]*User{}
	}
	if st.S.Vaults == nil {
		st.S.Vaults = map[string]*Vault{}
	}
	if st.S.Devices == nil {
		st.S.Devices = map[string]*Device{}
	}
	if st.S.Sessions == nil {
		st.S.Sessions = map[string]*Session{}
	}
	if st.S.Settings.RetentionDays == 0 {
		st.S.Settings.RetentionDays = 30
	}
	if st.S.Settings.MaxFileMB == 0 {
		st.S.Settings.MaxFileMB = defaultMaxFileMB
	}
	if st.S.Settings.SettingsRev < 1 {
		// big files are sent in pieces now: lift the old 100 MB default to 5 GB
		if st.S.Settings.MaxFileMB == 100 {
			st.S.Settings.MaxFileMB = defaultMaxFileMB
		}
		st.S.Settings.SettingsRev = 1
	}
	if st.S.Settings.GitHubRepo == "" {
		st.S.Settings.GitHubRepo = "freedomcommunications/advanced-vault-sync"
	}
	for id := range st.S.Vaults {
		if err := st.loadLog(id); err != nil {
			return nil, err
		}
	}
	return st, nil
}

// saveLocked writes state.json atomically. Caller holds st.mu (write).
func (st *Store) saveLocked() error {
	b, err := json.MarshalIndent(&st.S, "", " ")
	if err != nil {
		return err
	}
	tmp := filepath.Join(st.dir, "state.json.tmp")
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	f.Close()
	return os.Rename(tmp, filepath.Join(st.dir, "state.json"))
}

// Update runs fn under the write lock and saves the state if fn succeeds.
func (st *Store) Update(fn func(s *State) error) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if err := fn(&st.S); err != nil {
		return err
	}
	return st.saveLocked()
}

func (st *Store) View(fn func(s *State)) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	fn(&st.S)
}

func (st *Store) auditLocked(actor, action, detail string) {
	st.S.Audit = append(st.S.Audit, AuditEntry{Time: time.Now().UTC(), Actor: actor, Action: action, Detail: detail})
	if len(st.S.Audit) > maxAudit {
		st.S.Audit = st.S.Audit[len(st.S.Audit)-maxAudit:]
	}
}

func (st *Store) Audit(actor, action, detail string) {
	st.Update(func(s *State) error { st.auditLocked(actor, action, detail); return nil })
}

// ---- change logs ----

func (st *Store) logPath(vaultID string) string {
	return filepath.Join(st.dir, "vaults", vaultID+".jsonl")
}

func (st *Store) loadLog(vaultID string) error {
	vl := &vaultLog{heads: map[string]*Change{}, nextSeq: 1, notify: make(chan struct{})}
	p := st.logPath(vaultID)
	if f, err := os.Open(p); err == nil {
		sc := bufio.NewScanner(f)
		sc.Buffer(make([]byte, 1024*1024), 16*1024*1024)
		for sc.Scan() {
			var c Change
			if len(sc.Bytes()) == 0 {
				continue
			}
			if err := json.Unmarshal(sc.Bytes(), &c); err != nil {
				continue // skip a torn last line
			}
			vl.add(&c)
		}
		f.Close()
	}
	f, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	vl.file = f
	st.logs[vaultID] = vl
	return nil
}

func (vl *vaultLog) add(c *Change) {
	vl.entries = append(vl.entries, c)
	vl.heads[c.FileID] = c
	if c.Seq >= vl.nextSeq {
		vl.nextSeq = c.Seq + 1
	}
}

var ErrConflict = errors.New("conflict")

// AppendChange adds a change if baseVersion matches the file's head version.
// Returns the stored change, or ErrConflict with the current head.
func (st *Store) AppendChange(vaultID string, c *Change, baseVersion int) (*Change, *Change, error) {
	st.mu.Lock()
	defer st.mu.Unlock()
	vl := st.logs[vaultID]
	if vl == nil {
		return nil, nil, errors.New("no such vault")
	}
	head := vl.heads[c.FileID]
	headVer := 0
	if head != nil {
		headVer = head.Version
	}
	if headVer != baseVersion {
		return nil, head, ErrConflict
	}
	if c.Version != baseVersion+1 {
		return nil, head, errors.New("version must be base_version + 1")
	}
	c.Seq = vl.nextSeq
	c.Time = time.Now().UTC()
	b, _ := json.Marshal(c)
	if _, err := vl.file.Write(append(b, '\n')); err != nil {
		return nil, nil, err
	}
	if err := vl.file.Sync(); err != nil {
		return nil, nil, err
	}
	vl.add(c)
	close(vl.notify)
	vl.notify = make(chan struct{})
	return c, nil, nil
}

func (st *Store) ChangesSince(vaultID string, since int64, limit int) ([]*Change, int64) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	vl := st.logs[vaultID]
	if vl == nil {
		return nil, 0
	}
	i := sort.Search(len(vl.entries), func(i int) bool { return vl.entries[i].Seq > since })
	out := []*Change{}
	for ; i < len(vl.entries) && len(out) < limit; i++ {
		out = append(out, vl.entries[i])
	}
	return out, vl.nextSeq - 1
}

// WaitChannel returns a channel closed on the next append, plus the latest seq.
func (st *Store) WaitChannel(vaultID string) (<-chan struct{}, int64) {
	st.mu.RLock()
	defer st.mu.RUnlock()
	vl := st.logs[vaultID]
	if vl == nil {
		return nil, 0
	}
	return vl.notify, vl.nextSeq - 1
}

func (st *Store) FileHistory(vaultID, fileID string) []*Change {
	st.mu.RLock()
	defer st.mu.RUnlock()
	vl := st.logs[vaultID]
	out := []*Change{}
	if vl == nil {
		return out
	}
	for i := len(vl.entries) - 1; i >= 0; i-- {
		if vl.entries[i].FileID == fileID {
			out = append(out, vl.entries[i])
		}
	}
	return out
}

func (st *Store) DeletedHeads(vaultID string) []*Change {
	st.mu.RLock()
	defer st.mu.RUnlock()
	vl := st.logs[vaultID]
	out := []*Change{}
	if vl == nil {
		return out
	}
	for _, h := range vl.heads {
		if h.Deleted {
			out = append(out, h)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Seq > out[j].Seq })
	return out
}

func (st *Store) HasBlobRef(vaultID, hash string) bool {
	st.mu.RLock()
	defer st.mu.RUnlock()
	vl := st.logs[vaultID]
	if vl == nil {
		return false
	}
	for _, e := range vl.entries {
		if e.Hash == hash {
			return true
		}
	}
	return false
}

type VaultStats struct {
	Files   int
	Deleted int
	Bytes   int64
	Changes int
	LastSeq int64
	LastAt  time.Time
}

func (st *Store) Stats(vaultID string) VaultStats {
	st.mu.RLock()
	defer st.mu.RUnlock()
	vs := VaultStats{}
	vl := st.logs[vaultID]
	if vl == nil {
		return vs
	}
	for _, h := range vl.heads {
		if h.Deleted {
			vs.Deleted++
		} else {
			vs.Files++
			vs.Bytes += h.Size
		}
	}
	vs.Changes = len(vl.entries)
	vs.LastSeq = vl.nextSeq - 1
	if n := len(vl.entries); n > 0 {
		vs.LastAt = vl.entries[n-1].Time
	}
	return vs
}

func (st *Store) CreateVaultLog(vaultID string) error {
	st.mu.Lock()
	defer st.mu.Unlock()
	if _, ok := st.logs[vaultID]; ok {
		return nil
	}
	return st.loadLog(vaultID)
}

// DeleteVaultData removes a vault's log and blobs. Caller removes it from State.
func (st *Store) DeleteVaultData(vaultID string) error {
	st.mu.Lock()
	vl := st.logs[vaultID]
	if vl != nil {
		vl.file.Close()
		close(vl.notify)
		delete(st.logs, vaultID)
	}
	st.mu.Unlock()
	os.Remove(st.logPath(vaultID))
	return os.RemoveAll(filepath.Join(st.dir, "blobs", vaultID))
}

// Prune drops history older than the retention window. The newest entry of every
// file is always kept; tombstones older than the window are dropped entirely.
// Blobs no longer referenced are deleted. Returns number of entries removed.
func (st *Store) Prune(vaultID string, retention time.Duration) (int, error) {
	cutoff := time.Now().Add(-retention)
	st.mu.Lock()
	vl := st.logs[vaultID]
	if vl == nil {
		st.mu.Unlock()
		return 0, nil
	}
	// the last real version before a recent tombstone stays, so a deleted file can be restored
	lastLive := map[string]*Change{}
	for _, e := range vl.entries {
		if !e.Deleted {
			lastLive[e.FileID] = e
		}
	}
	pinned := map[*Change]bool{}
	for id, h := range vl.heads {
		if h.Deleted && !h.Time.Before(cutoff) && lastLive[id] != nil {
			pinned[lastLive[id]] = true
		}
	}
	keep := make([]*Change, 0, len(vl.entries))
	removed := 0
	for _, e := range vl.entries {
		isHead := vl.heads[e.FileID] == e
		if isHead && !(e.Deleted && e.Time.Before(cutoff)) {
			keep = append(keep, e)
			continue
		}
		if !e.Time.Before(cutoff) || pinned[e] {
			keep = append(keep, e)
			continue
		}
		removed++
	}
	if removed == 0 {
		live := map[string]bool{}
		for _, e := range vl.entries {
			for _, h := range e.BlobHashes() {
				live[h] = true
			}
		}
		st.mu.Unlock()
		st.sweepBlobs(vaultID, live)
		return 0, nil
	}
	// a file whose tombstone aged out loses its head too
	heads := map[string]*Change{}
	for _, e := range keep {
		heads[e.FileID] = e
	}
	// rewrite log
	p := st.logPath(vaultID)
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		st.mu.Unlock()
		return 0, err
	}
	w := bufio.NewWriter(f)
	for _, e := range keep {
		b, _ := json.Marshal(e)
		w.Write(b)
		w.WriteByte('\n')
	}
	w.Flush()
	f.Sync()
	f.Close()
	vl.file.Close()
	if err := os.Rename(tmp, p); err != nil {
		st.mu.Unlock()
		return 0, err
	}
	nf, err := os.OpenFile(p, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		st.mu.Unlock()
		return 0, err
	}
	vl.file = nf
	vl.entries = keep
	vl.heads = heads
	live := map[string]bool{}
	for _, e := range keep {
		for _, h := range e.BlobHashes() {
			live[h] = true
		}
	}
	st.mu.Unlock()
	st.sweepBlobs(vaultID, live)
	return removed, nil
}

// sweepBlobs deletes stored blobs nothing refers to (old versions, pieces of an
// upload that was never finished). Files younger than a day are left alone, so
// an upload in progress is never touched.
func (st *Store) sweepBlobs(vaultID string, live map[string]bool) {
	root := filepath.Join(st.dir, "blobs", vaultID)
	filepath.Walk(root, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return nil
		}
		if !live[info.Name()] && time.Since(info.ModTime()) > 24*time.Hour {
			os.Remove(path)
		}
		return nil
	})
}
