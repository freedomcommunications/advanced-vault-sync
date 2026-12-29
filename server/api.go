package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

var (
	hexID   = regexp.MustCompile(`^[0-9a-f]{24}$`)
	hex64   = regexp.MustCompile(`^[0-9a-f]{64}$`)
	nameRe  = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	maxSkew = 5 * time.Minute
)

type nonceCache struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func (n *nonceCache) use(key string) bool {
	n.mu.Lock()
	defer n.mu.Unlock()
	now := time.Now()
	if len(n.seen) > 50000 {
		for k, t := range n.seen {
			if now.Sub(t) > 2*maxSkew {
				delete(n.seen, k)
			}
		}
	}
	if _, ok := n.seen[key]; ok {
		return false
	}
	n.seen[key] = now
	return true
}

type limiter struct {
	mu    sync.Mutex
	fails map[string][]time.Time
}

// allow reports whether this IP has fewer than 10 failures in the last 15 minutes.
func (l *limiter) allow(ip string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	cut := time.Now().Add(-15 * time.Minute)
	keep := l.fails[ip][:0]
	for _, t := range l.fails[ip] {
		if t.After(cut) {
			keep = append(keep, t)
		}
	}
	l.fails[ip] = keep
	return len(keep) < 10
}

func (l *limiter) fail(ip string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.fails[ip] = append(l.fails[ip], time.Now())
}

func clientIP(r *http.Request) string {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return h
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

func apiErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func sha256hex(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// chunkMax is the largest encrypted piece of a big file (8 MiB of data + nonce and tag).
const chunkMax = 8*1024*1024 + 1024

// smallMax is the largest file sent in one piece. Bigger files come in chunks.
// It stays at 100 MB so older plugin versions keep working.
const smallMax = 100 * 1024 * 1024

func (s *Server) maxBody() int64 {
	return smallMax*4/3 + 2*1024*1024
}

// deviceAuth checks a signed device request. Pending devices pass only if allowPending.
func (s *Server) deviceAuth(w http.ResponseWriter, r *http.Request, allowPending bool) (*Device, []byte, bool) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, s.maxBody()))
	if err != nil {
		apiErr(w, http.StatusRequestEntityTooLarge, "request too large")
		return nil, nil, false
	}
	devID := r.Header.Get("X-AVS-Device")
	ts := r.Header.Get("X-AVS-Time")
	nonce := r.Header.Get("X-AVS-Nonce")
	sig := r.Header.Get("X-AVS-Sig")
	ms, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || !hexID.MatchString(devID) || len(nonce) < 16 || len(nonce) > 64 {
		apiErr(w, http.StatusUnauthorized, "missing or bad signature headers")
		return nil, nil, false
	}
	if d := time.Since(time.UnixMilli(ms)); d > maxSkew || d < -maxSkew {
		apiErr(w, http.StatusUnauthorized, "clock skew too large; check this computer's time")
		return nil, nil, false
	}
	var dev Device
	var found bool
	var inactivity int
	s.st.View(func(st *State) {
		if d, ok := st.Devices[devID]; ok {
			dev = *d
			found = true
		}
		inactivity = st.Settings.InactivityDays
	})
	if !found {
		apiErr(w, http.StatusUnauthorized, "unknown device")
		return nil, nil, false
	}
	msg := "avs-req\n" + r.Method + "\n" + r.URL.RequestURI() + "\n" + ts + "\n" + nonce + "\n" + sha256hex(body)
	if !verifySig(dev.SignPub, []byte(msg), sig) {
		apiErr(w, http.StatusUnauthorized, "bad signature")
		return nil, nil, false
	}
	if !s.nonces.use(devID + ":" + nonce) {
		apiErr(w, http.StatusUnauthorized, "replayed request")
		return nil, nil, false
	}
	if dev.Status == "approved" && inactivity > 0 && !dev.LastSeen.IsZero() && time.Since(dev.LastSeen) > time.Duration(inactivity)*24*time.Hour {
		s.st.Update(func(st *State) error {
			if d := st.Devices[devID]; d != nil {
				s.revokeLocked(st, d, "inactive")
				s.st.auditLocked("system", "device.expired", d.Name)
			}
			return nil
		})
		dev.Status = "revoked"
	}
	s.touch(devID, clientIP(r), r.Header.Get("X-AVS-Plugin"))
	if dev.Status == "approved" || (allowPending && dev.Status == "pending") || (allowPending && r.URL.Path == "/api/v1/device") {
		return &dev, body, true
	}
	apiErr(w, http.StatusForbidden, "device is "+dev.Status)
	return nil, nil, false
}

// touch records last-seen without writing state.json on every request.
func (s *Server) touch(devID, ip, plugin string) {
	s.st.mu.Lock()
	if d := s.st.S.Devices[devID]; d != nil {
		d.LastSeen = time.Now().UTC()
		d.IP = ip
		if plugin != "" {
			d.PluginVersion = plugin
		}
		s.dirty = true
	}
	s.st.mu.Unlock()
}

// revokeLocked marks a device revoked and flags its vault for a key roll.
func (s *Server) revokeLocked(st *State, d *Device, reason string) {
	d.Status = "revoked"
	d.StatusReason = reason
	d.ApprovalSig = ""
	if v := st.Vaults[d.VaultID]; v != nil && v.Initialized {
		v.RotationNeeded = true
	}
}

// vaultFor returns a copy of the vault and the device's access mode, or writes an error.
func (s *Server) vaultFor(w http.ResponseWriter, dev *Device, vaultID string, needJoined bool) (*Vault, string, bool) {
	var v Vault
	var mode string
	var ok, userOK bool
	s.st.View(func(st *State) {
		vv := st.Vaults[vaultID]
		if vv == nil {
			return
		}
		ok = true
		v = *vv
		v.Wraps = append([]Wrap(nil), vv.Wraps...)
		if u := st.Users[dev.UserID]; u != nil && !u.Disabled {
			userOK = true
			mode = vv.Access[dev.UserID]
		}
	})
	if !ok || !userOK || mode == "" {
		apiErr(w, http.StatusNotFound, "no such vault, or no access")
		return nil, "", false
	}
	if needJoined && dev.VaultID != vaultID {
		apiErr(w, http.StatusForbidden, "this device has not joined that vault")
		return nil, "", false
	}
	return &v, mode, true
}

// ---- handlers ----

func (s *Server) apiInfo(w http.ResponseWriter, r *http.Request) {
	pub := s.mk.Pub()
	writeJSON(w, 200, map[string]any{
		"name":        "Advanced Vault Sync Server",
		"version":     Version,
		"master_pub":  pub,
		"fingerprint": fingerprint(pub),
		"chain":       s.mk.Chain(),
		"time":        time.Now().UnixMilli(),
	})
}

type registerReq struct {
	Username      string `json:"username"`
	Password      string `json:"password"`
	DeviceName    string `json:"device_name"`
	OS            string `json:"os"`
	SignPub       string `json:"sign_pub"`
	ECDHPub       string `json:"ecdh_pub"`
	PluginVersion string `json:"plugin_version"`
	Time          int64  `json:"time"`
	Sig           string `json:"sig"` // new sign key over "avs-register\n"+username+"\n"+sign_pub+"\n"+ecdh_pub+"\n"+time
}

func (s *Server) apiRegister(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !s.limit.allow(ip) {
		apiErr(w, http.StatusTooManyRequests, "too many failed attempts; wait 15 minutes")
		return
	}
	var req registerReq
	if err := json.NewDecoder(io.LimitReader(r.Body, 64*1024)).Decode(&req); err != nil {
		apiErr(w, 400, "bad request")
		return
	}
	req.DeviceName = strings.TrimSpace(req.DeviceName)
	if req.DeviceName == "" || len(req.DeviceName) > 80 {
		apiErr(w, 400, "device name must be 1-80 characters")
		return
	}
	if _, err := parseP256Pub(req.SignPub); err != nil {
		apiErr(w, 400, "bad sign_pub")
		return
	}
	if _, err := parseP256Pub(req.ECDHPub); err != nil {
		apiErr(w, 400, "bad ecdh_pub")
		return
	}
	if d := time.Since(time.UnixMilli(req.Time)); d > maxSkew || d < -maxSkew {
		apiErr(w, 400, "clock skew too large; check this computer's time")
		return
	}
	msg := fmt.Sprintf("avs-register\n%s\n%s\n%s\n%d", req.Username, req.SignPub, req.ECDHPub, req.Time)
	if !verifySig(req.SignPub, []byte(msg), req.Sig) {
		apiErr(w, 400, "bad registration signature")
		return
	}
	var user User
	var found bool
	s.st.View(func(st *State) {
		for _, u := range st.Users {
			if strings.EqualFold(u.Username, req.Username) {
				user = *u
				found = true
			}
		}
	})
	if !found {
		checkPassword(dummyHash, req.Password)
		s.limit.fail(ip)
		apiErr(w, http.StatusUnauthorized, "wrong username or password")
		return
	}
	if !checkPassword(user.PwHash, req.Password) || user.Disabled {
		s.limit.fail(ip)
		apiErr(w, http.StatusUnauthorized, "wrong username or password")
		return
	}
	dev := &Device{
		ID: newID(), UserID: user.ID, Name: req.DeviceName, OS: trunc(req.OS, 40),
		SignPub: req.SignPub, ECDHPub: req.ECDHPub, Status: "pending",
		PluginVersion: trunc(req.PluginVersion, 20), IP: ip, Created: time.Now().UTC(), LastSeen: time.Now().UTC(),
	}
	err := s.st.Update(func(st *State) error {
		for _, d := range st.Devices {
			if d.SignPub == req.SignPub {
				return errors.New("this key is already registered")
			}
		}
		st.Devices[dev.ID] = dev
		s.st.auditLocked(user.Username, "device.register", dev.Name+" from "+ip)
		return nil
	})
	if err != nil {
		apiErr(w, 409, err.Error())
		return
	}
	pub := s.mk.Pub()
	writeJSON(w, 200, map[string]any{
		"device_id":          dev.ID,
		"user_id":            user.ID,
		"status":             dev.Status,
		"master_pub":         pub,
		"fingerprint":        fingerprint(pub),
		"device_fingerprint": fingerprint(dev.SignPub),
	})
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func (s *Server) apiDevice(w http.ResponseWriter, r *http.Request) {
	dev, _, ok := s.deviceAuth(w, r, true)
	if !ok {
		return
	}
	writeJSON(w, 200, map[string]any{
		"id": dev.ID, "user_id": dev.UserID, "name": dev.Name, "status": dev.Status,
		"status_reason": dev.StatusReason, "approval_sig": dev.ApprovalSig, "vault_id": dev.VaultID,
		"sign_pub": dev.SignPub, "ecdh_pub": dev.ECDHPub,
	})
}

func (s *Server) apiVaults(w http.ResponseWriter, r *http.Request) {
	dev, _, ok := s.deviceAuth(w, r, false)
	if !ok {
		return
	}
	type vi struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Mode        string `json:"mode"`
		Initialized bool   `json:"initialized"`
		KeyVersion  int    `json:"key_version"`
	}
	out := []vi{}
	s.st.View(func(st *State) {
		if u := st.Users[dev.UserID]; u == nil || u.Disabled {
			return
		}
		for _, v := range st.Vaults {
			if m := v.Access[dev.UserID]; m != "" {
				out = append(out, vi{v.ID, v.Name, m, v.Initialized, v.KeyVersion})
			}
		}
	})
	writeJSON(w, 200, map[string]any{"vaults": out})
}

func (s *Server) apiJoin(w http.ResponseWriter, r *http.Request) {
	dev, _, ok := s.deviceAuth(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, _, ok := s.vaultFor(w, dev, id, false); !ok {
		return
	}
	s.st.Update(func(st *State) error {
		d := st.Devices[dev.ID]
		if d.VaultID != "" && d.VaultID != id {
			if old := st.Vaults[d.VaultID]; old != nil && old.Initialized {
				old.RotationNeeded = true
			}
		}
		d.VaultID = id
		s.st.auditLocked(d.Name, "device.join", st.Vaults[id].Name)
		return nil
	})
	go s.escrowSweep()
	writeJSON(w, 200, map[string]any{"ok": true})
}

type wrapIn struct {
	Recipient string `json:"recipient"`
	Version   int    `json:"version"`
	Wrap      string `json:"wrap"`
}

type initReq struct {
	RecoveryPub string   `json:"recovery_pub"`
	Wraps       []wrapIn `json:"wraps"`
}

func (s *Server) apiInit(w http.ResponseWriter, r *http.Request) {
	dev, body, ok := s.deviceAuth(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	_, mode, ok := s.vaultFor(w, dev, id, true)
	if !ok {
		return
	}
	if mode != "rw" {
		apiErr(w, 403, "read-only access can't set up a vault")
		return
	}
	var req initReq
	if err := json.Unmarshal(body, &req); err != nil {
		apiErr(w, 400, "bad request")
		return
	}
	if _, err := parseP256Pub(req.RecoveryPub); err != nil {
		apiErr(w, 400, "bad recovery_pub")
		return
	}
	var self, rec, esc int
	for _, wi := range req.Wraps {
		if wi.Version != 1 || len(wi.Wrap) > 4096 {
			apiErr(w, 400, "init wraps must be version 1")
			return
		}
		switch wi.Recipient {
		case dev.ID:
			self++
		case "recovery":
			rec++
		case "escrow":
			esc++
		default:
			apiErr(w, 400, "init wraps go only to this device, the recovery key and the escrow")
			return
		}
	}
	if self != 1 || rec != 1 || esc > 1 {
		apiErr(w, 400, "init needs one wrap for this device and one for the recovery key")
		return
	}
	err := s.st.Update(func(st *State) error {
		v := st.Vaults[id]
		if v.Initialized {
			return errors.New("vault already set up")
		}
		v.Initialized = true
		v.KeyVersion = 1
		v.RecoveryPub = req.RecoveryPub
		now := time.Now().UTC()
		for _, wi := range req.Wraps {
			v.Wraps = append(v.Wraps, Wrap{Version: 1, Recipient: wi.Recipient, Wrap: wi.Wrap, By: dev.ID, Created: now})
		}
		s.st.auditLocked(dev.Name, "vault.init", v.Name)
		return nil
	})
	if err != nil {
		apiErr(w, 409, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true, "key_version": 1})
}

func (s *Server) apiKeys(w http.ResponseWriter, r *http.Request) {
	dev, _, ok := s.deviceAuth(w, r, false)
	if !ok {
		return
	}
	v, _, ok := s.vaultFor(w, dev, r.PathValue("id"), true)
	if !ok {
		return
	}
	mine := []Wrap{}
	rec := []Wrap{}
	for _, wr := range v.Wraps {
		if wr.Recipient == dev.ID {
			mine = append(mine, wr)
		} else if wr.Recipient == "recovery" {
			rec = append(rec, wr)
		}
	}
	escPub, escSig := s.escrowPub()
	writeJSON(w, 200, map[string]any{
		"initialized": v.Initialized, "key_version": v.KeyVersion, "rotation_needed": v.RotationNeeded,
		"recovery_pub": v.RecoveryPub, "wraps": mine, "recovery_wraps": rec,
		"escrow_pub": escPub, "escrow_sig": escSig,
	})
}

type memberOut struct {
	DeviceID    string `json:"device_id"`
	UserID      string `json:"user_id"`
	Name        string `json:"name"`
	SignPub     string `json:"sign_pub"`
	ECDHPub     string `json:"ecdh_pub"`
	ApprovalSig string `json:"approval_sig"`
	Has         []int  `json:"has"`
}

// membersLocked lists approved devices that joined the vault and whose user still has access.
func membersLocked(st *State, v *Vault) []memberOut {
	out := []memberOut{}
	for _, d := range st.Devices {
		if d.VaultID != v.ID || d.Status != "approved" {
			continue
		}
		u := st.Users[d.UserID]
		if u == nil || u.Disabled || v.Access[d.UserID] == "" {
			continue
		}
		has := []int{}
		for _, wr := range v.Wraps {
			if wr.Recipient == d.ID {
				has = append(has, wr.Version)
			}
		}
		out = append(out, memberOut{d.ID, d.UserID, d.Name, d.SignPub, d.ECDHPub, d.ApprovalSig, has})
	}
	return out
}

func (s *Server) apiMembers(w http.ResponseWriter, r *http.Request) {
	dev, _, ok := s.deviceAuth(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, _, ok := s.vaultFor(w, dev, id, true); !ok {
		return
	}
	var members []memberOut
	var v Vault
	recHas, escHas := []int{}, []int{}
	s.st.View(func(st *State) {
		vv := st.Vaults[id]
		v = *vv
		members = membersLocked(st, vv)
		for _, wr := range vv.Wraps {
			switch wr.Recipient {
			case "recovery":
				recHas = append(recHas, wr.Version)
			case "escrow":
				escHas = append(escHas, wr.Version)
			}
		}
	})
	escPub, escSig := s.escrowPub()
	writeJSON(w, 200, map[string]any{
		"key_version": v.KeyVersion, "rotation_needed": v.RotationNeeded, "recovery_pub": v.RecoveryPub,
		"recovery_has": recHas, "members": members, "master_chain": s.mk.Chain(),
		"escrow_pub": escPub, "escrow_sig": escSig, "escrow_has": escHas,
	})
}

type keysReq struct {
	KeyVersion int      `json:"key_version"`
	Wraps      []wrapIn `json:"wraps"`
}

func (s *Server) apiPostKeys(w http.ResponseWriter, r *http.Request) {
	dev, body, ok := s.deviceAuth(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, _, ok := s.vaultFor(w, dev, id, true); !ok {
		return
	}
	var req keysReq
	if err := json.Unmarshal(body, &req); err != nil {
		apiErr(w, 400, "bad request")
		return
	}
	added := 0
	err := s.st.Update(func(st *State) error {
		v := st.Vaults[id]
		if !v.Initialized {
			return errors.New("vault not set up")
		}
		// the sender must hold the current key itself
		holds := false
		for _, wr := range v.Wraps {
			if wr.Recipient == dev.ID && wr.Version == v.KeyVersion {
				holds = true
			}
		}
		// a device may always record keys for itself (after unlocking with the recovery key)
		onlySelf := req.KeyVersion == v.KeyVersion
		for _, wi := range req.Wraps {
			if wi.Recipient != dev.ID {
				onlySelf = false
			}
		}
		if !holds && !onlySelf {
			return errors.New("this device doesn't hold the current vault key")
		}
		members := map[string]bool{}
		for _, m := range membersLocked(st, v) {
			members[m.DeviceID] = true
		}
		exists := map[string]bool{}
		for _, wr := range v.Wraps {
			exists[fmt.Sprintf("%d/%s", wr.Version, wr.Recipient)] = true
		}
		now := time.Now().UTC()
		if req.KeyVersion == v.KeyVersion+1 {
			// key roll: every member and the recovery key must get the new key
			got := map[string]bool{}
			for _, wi := range req.Wraps {
				if wi.Version == req.KeyVersion {
					got[wi.Recipient] = true
				}
			}
			for m := range members {
				if !got[m] {
					return fmt.Errorf("key roll is missing a wrap for device %s", m)
				}
			}
			if !got["recovery"] {
				return errors.New("key roll is missing the recovery wrap")
			}
			if st.Escrow != nil && !got["escrow"] {
				return errors.New("key roll is missing the escrow wrap")
			}
			v.KeyVersion = req.KeyVersion
			v.RotationNeeded = false
			s.st.auditLocked(dev.Name, "vault.key_roll", fmt.Sprintf("%s → key version %d", v.Name, v.KeyVersion))
		} else if req.KeyVersion != v.KeyVersion {
			return errors.New("key_version must be the current version or the next one")
		}
		for _, wi := range req.Wraps {
			if wi.Version < 1 || wi.Version > v.KeyVersion || len(wi.Wrap) > 4096 {
				return errors.New("bad wrap version")
			}
			if wi.Recipient == "escrow" && st.Escrow == nil {
				continue
			}
			if wi.Recipient != "recovery" && wi.Recipient != "escrow" && !members[wi.Recipient] {
				return fmt.Errorf("device %s isn't an approved member of this vault", wi.Recipient)
			}
			if wi.Recipient == "recovery" && wi.Version != req.KeyVersion {
				continue
			}
			k := fmt.Sprintf("%d/%s", wi.Version, wi.Recipient)
			if exists[k] {
				continue
			}
			exists[k] = true
			v.Wraps = append(v.Wraps, Wrap{Version: wi.Version, Recipient: wi.Recipient, Wrap: wi.Wrap, By: dev.ID, Created: now})
			added++
		}
		if added > 0 {
			s.st.auditLocked(dev.Name, "vault.key_share", fmt.Sprintf("%s: %d key wraps", v.Name, added))
		}
		return nil
	})
	if err != nil {
		apiErr(w, 409, err.Error())
		return
	}
	if added > 0 {
		go s.escrowSweep()
	}
	writeJSON(w, 200, map[string]any{"ok": true, "added": added})
}

func (s *Server) apiChanges(w http.ResponseWriter, r *http.Request) {
	dev, _, ok := s.deviceAuth(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, _, ok := s.vaultFor(w, dev, id, true); !ok {
		return
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	if limit <= 0 || limit > 1000 {
		limit = 500
	}
	ch, latest := s.st.ChangesSince(id, since, limit)
	writeJSON(w, 200, map[string]any{"changes": ch, "latest": latest, "devices": s.deviceNames()})
}

func (s *Server) apiWait(w http.ResponseWriter, r *http.Request) {
	dev, _, ok := s.deviceAuth(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, _, ok := s.vaultFor(w, dev, id, true); !ok {
		return
	}
	since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
	c, latest := s.st.WaitChannel(id)
	if latest <= since && c != nil {
		select {
		case <-c:
		case <-time.After(25 * time.Second):
		case <-r.Context().Done():
			return
		}
		_, latest = s.st.WaitChannel(id)
	}
	writeJSON(w, 200, map[string]any{"latest": latest})
}

type putReq struct {
	BaseVersion int    `json:"base_version"`
	KeyVersion  int    `json:"key_version"`
	Hash        string `json:"hash"`
	Deleted     bool   `json:"deleted"`
	EncPath     string `json:"enc_path"`
	Blob        string `json:"blob"`
	Chunks      string `json:"chunks"` // big files: JSON list of pieces already uploaded; Hash = its SHA-256
	Sig         string `json:"sig"`
}

func changeMessage(vaultID, fileID string, version int, hash string, deleted bool, keyVersion int, encPath string) string {
	d := "0"
	if deleted {
		d = "1"
	}
	return fmt.Sprintf("avs-change\n%s\n%s\n%d\n%s\n%s\n%d\n%s", vaultID, fileID, version, hash, d, keyVersion, sha256hex([]byte(encPath)))
}

func (s *Server) blobPath(vaultID, hash string) string {
	return filepath.Join(s.st.dir, "blobs", vaultID, hash[:2], hash)
}

func (s *Server) apiPut(w http.ResponseWriter, r *http.Request) {
	dev, body, ok := s.deviceAuth(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	fileID := r.PathValue("file")
	if !hex64.MatchString(fileID) {
		apiErr(w, 400, "bad file id")
		return
	}
	v, mode, ok := s.vaultFor(w, dev, id, true)
	if !ok {
		return
	}
	if mode != "rw" {
		apiErr(w, 403, "read-only access")
		return
	}
	var req putReq
	if err := json.Unmarshal(body, &req); err != nil {
		apiErr(w, 400, "bad request")
		return
	}
	if req.KeyVersion != v.KeyVersion {
		apiErr(w, 409, "stale key version; refresh keys")
		return
	}
	if len(req.EncPath) == 0 || len(req.EncPath) > 8192 {
		apiErr(w, 400, "bad enc_path")
		return
	}
	var blob []byte
	var size int64
	var mb int
	s.st.View(func(st *State) { mb = st.Settings.MaxFileMB })
	limit := int64(mb) * 1024 * 1024
	if !req.Deleted && req.Chunks != "" {
		// a big file: its pieces were uploaded first, this names them in order
		if req.Blob != "" || sha256hex([]byte(req.Chunks)) != req.Hash {
			apiErr(w, 400, "chunk list doesn't match its hash")
			return
		}
		var refs []ChunkRef
		if err := json.Unmarshal([]byte(req.Chunks), &refs); err != nil || len(refs) == 0 || len(refs) > 1<<20 {
			apiErr(w, 400, "bad chunk list")
			return
		}
		for _, ref := range refs {
			if !hex64.MatchString(ref.H) || ref.S <= 0 || ref.S > chunkMax {
				apiErr(w, 400, "bad chunk list")
				return
			}
			if fi, err := os.Stat(s.blobPath(id, ref.H)); err != nil || fi.Size() != ref.S {
				apiErr(w, 400, "a piece of this file wasn't uploaded")
				return
			}
			size += ref.S
		}
		if size > limit+int64(len(refs))*64 {
			apiErr(w, 413, fmt.Sprintf("file is over the %d MB limit", mb))
			return
		}
	} else if !req.Deleted {
		var err error
		blob, err = b64.DecodeString(req.Blob)
		if err != nil {
			apiErr(w, 400, "bad blob")
			return
		}
		if int64(len(blob)) > min(limit, smallMax)+64 {
			apiErr(w, 413, fmt.Sprintf("file is over the %d MB limit", mb))
			return
		}
		if sha256hex(blob) != req.Hash {
			apiErr(w, 400, "hash doesn't match blob")
			return
		}
		size = int64(len(blob))
	} else if req.Hash != "" || req.Chunks != "" {
		apiErr(w, 400, "a delete carries no hash")
		return
	}
	version := req.BaseVersion + 1
	msg := changeMessage(id, fileID, version, req.Hash, req.Deleted, req.KeyVersion, req.EncPath)
	if !verifySig(dev.SignPub, []byte(msg), req.Sig) {
		apiErr(w, 400, "bad change signature")
		return
	}
	if !req.Deleted && req.Chunks == "" {
		p := s.blobPath(id, req.Hash)
		if _, err := os.Stat(p); err != nil {
			os.MkdirAll(filepath.Dir(p), 0o700)
			tmp := p + ".tmp" + randToken(4)
			if err := os.WriteFile(tmp, blob, 0o600); err != nil {
				apiErr(w, 500, "storage error")
				return
			}
			if err := os.Rename(tmp, p); err != nil {
				apiErr(w, 500, "storage error")
				return
			}
		}
	}
	c := &Change{FileID: fileID, Version: version, Hash: req.Hash, Size: size, Deleted: req.Deleted,
		KeyVersion: req.KeyVersion, DeviceID: dev.ID, EncPath: req.EncPath, Chunks: req.Chunks, Sig: req.Sig}
	stored, head, err := s.st.AppendChange(id, c, req.BaseVersion)
	if errors.Is(err, ErrConflict) {
		writeJSON(w, 409, map[string]any{"error": "conflict", "head": head})
		return
	}
	if err != nil {
		apiErr(w, 400, err.Error())
		return
	}
	writeJSON(w, 200, map[string]any{"seq": stored.Seq, "version": stored.Version})
}

func (s *Server) apiBlob(w http.ResponseWriter, r *http.Request) {
	dev, _, ok := s.deviceAuth(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	hash := r.PathValue("hash")
	if !hex64.MatchString(hash) {
		apiErr(w, 400, "bad hash")
		return
	}
	if _, _, ok := s.vaultFor(w, dev, id, true); !ok {
		return
	}
	f, err := os.Open(s.blobPath(id, hash))
	if err != nil {
		apiErr(w, 404, "no such blob")
		return
	}
	defer f.Close()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Cache-Control", "no-store")
	io.Copy(w, f)
}

func (s *Server) apiHistory(w http.ResponseWriter, r *http.Request) {
	dev, _, ok := s.deviceAuth(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	fileID := r.PathValue("file")
	if _, _, ok := s.vaultFor(w, dev, id, true); !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"history": s.st.FileHistory(id, fileID), "devices": s.deviceNames()})
}

func (s *Server) apiDeleted(w http.ResponseWriter, r *http.Request) {
	dev, _, ok := s.deviceAuth(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	if _, _, ok := s.vaultFor(w, dev, id, true); !ok {
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": s.st.DeletedHeads(id), "devices": s.deviceNames()})
}

func (s *Server) deviceNames() map[string]string {
	out := map[string]string{}
	s.st.View(func(st *State) {
		for _, d := range st.Devices {
			out[d.ID] = d.Name
		}
	})
	return out
}

// ---- plugin self-update ----

func (s *Server) pluginVersion() string {
	b, err := fs.ReadFile(pluginFS, "plugin_dist/manifest.json")
	if err != nil {
		return ""
	}
	var m struct {
		Version string `json:"version"`
	}
	json.Unmarshal(b, &m)
	return m.Version
}

func (s *Server) apiPluginManifest(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.deviceAuth(w, r, true); !ok {
		return
	}
	files := map[string]string{}
	for _, n := range []string{"manifest.json", "main.js", "styles.css"} {
		if b, err := fs.ReadFile(pluginFS, "plugin_dist/"+n); err == nil {
			files[n] = sha256hex(b)
		}
	}
	writeJSON(w, 200, map[string]any{"version": s.pluginVersion(), "files": files})
}

func (s *Server) apiPluginFile(w http.ResponseWriter, r *http.Request) {
	if _, _, ok := s.deviceAuth(w, r, true); !ok {
		return
	}
	name := r.PathValue("name")
	if name != "manifest.json" && name != "main.js" && name != "styles.css" {
		apiErr(w, 404, "not found")
		return
	}
	b, err := fs.ReadFile(pluginFS, "plugin_dist/"+name)
	if err != nil {
		apiErr(w, 404, "not found")
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Write(b)
}

// apiPutChunk stores one encrypted piece of a big file. The body is the raw
// bytes; the address names their SHA-256.
func (s *Server) apiPutChunk(w http.ResponseWriter, r *http.Request) {
	dev, body, ok := s.deviceAuth(w, r, false)
	if !ok {
		return
	}
	id := r.PathValue("id")
	hash := r.PathValue("hash")
	if !hex64.MatchString(hash) {
		apiErr(w, 400, "bad hash")
		return
	}
	_, mode, ok := s.vaultFor(w, dev, id, true)
	if !ok {
		return
	}
	if mode != "rw" {
		apiErr(w, 403, "read-only access")
		return
	}
	if len(body) == 0 || len(body) > chunkMax {
		apiErr(w, 413, "chunk too big")
		return
	}
	if sha256hex(body) != hash {
		apiErr(w, 400, "chunk doesn't match its hash")
		return
	}
	p := s.blobPath(id, hash)
	if _, err := os.Stat(p); err == nil {
		now := time.Now()
		os.Chtimes(p, now, now) // keep it from being swept before the file is committed
		writeJSON(w, 200, map[string]any{"ok": true})
		return
	}
	os.MkdirAll(filepath.Dir(p), 0o700)
	tmp := p + ".tmp" + randToken(4)
	if err := os.WriteFile(tmp, body, 0o600); err != nil {
		apiErr(w, 500, "storage error")
		return
	}
	if err := os.Rename(tmp, p); err != nil {
		apiErr(w, 500, "storage error")
		return
	}
	writeJSON(w, 200, map[string]any{"ok": true})
}
