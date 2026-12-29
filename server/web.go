package main

import (
	"archive/zip"
	"crypto/subtle"
	"fmt"
	"html/template"
	"io/fs"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
)

type webUI struct {
	s     *Server
	pages map[string]*template.Template
}

var funcs = template.FuncMap{
	"ago": func(t time.Time) string {
		if t.IsZero() {
			return "never"
		}
		d := time.Since(t)
		switch {
		case d < time.Minute:
			return "just now"
		case d < time.Hour:
			return fmt.Sprintf("%d min ago", int(d.Minutes()))
		case d < 48*time.Hour:
			return fmt.Sprintf("%d h ago", int(d.Hours()))
		default:
			return fmt.Sprintf("%d days ago", int(d.Hours()/24))
		}
	},
	"when":  func(t time.Time) string { return t.Local().Format("2006-01-02 15:04") },
	"bytes": humanBytes,
	"fp":    fingerprint,
}

func humanBytes(n int64) string {
	f := float64(n)
	for _, u := range []string{"B", "KB", "MB", "GB"} {
		if f < 1024 {
			if u == "B" {
				return fmt.Sprintf("%d B", n)
			}
			return fmt.Sprintf("%.1f %s", f, u)
		}
		f /= 1024
	}
	return fmt.Sprintf("%.1f TB", f)
}

func newWebUI(s *Server) *webUI {
	w := &webUI{s: s, pages: map[string]*template.Template{}}
	for _, p := range []string{"login", "dashboard", "users", "vaults", "devices", "keys", "updates", "settings", "audit", "phone"} {
		t := template.Must(template.New("layout.html").Funcs(funcs).ParseFS(webFS, "web/templates/layout.html", "web/templates/"+p+".html"))
		w.pages[p] = t
	}
	return w
}

func (w *webUI) routes(m *http.ServeMux) {
	static, _ := fs.Sub(webFS, "web/static")
	m.Handle("GET /static/", http.StripPrefix("/static/", http.FileServerFS(static)))
	m.HandleFunc("GET /login", w.loginPage)
	m.HandleFunc("POST /login", w.loginPost)
	m.HandleFunc("POST /logout", w.auth(w.logout))
	m.HandleFunc("GET /{$}", w.auth(w.dashboard))
	m.HandleFunc("GET /users", w.auth(w.usersPage))
	m.HandleFunc("POST /users", w.auth(w.usersPost))
	m.HandleFunc("GET /vaults", w.auth(w.vaultsPage))
	m.HandleFunc("POST /vaults", w.auth(w.vaultsPost))
	m.HandleFunc("GET /devices", w.auth(w.devicesPage))
	m.HandleFunc("POST /devices", w.auth(w.devicesPost))
	m.HandleFunc("GET /keys", w.auth(w.keysPage))
	m.HandleFunc("POST /keys", w.auth(w.keysPost))
	m.HandleFunc("GET /updates", w.auth(w.updatesPage))
	m.HandleFunc("POST /updates", w.auth(w.updatesPost))
	m.HandleFunc("GET /settings", w.auth(w.settingsPage))
	m.HandleFunc("POST /settings", w.auth(w.settingsPost))
	m.HandleFunc("GET /audit", w.auth(w.auditPage))
	m.HandleFunc("GET /download/advanced-vault-sync.zip", w.auth(w.downloadPlugin))
	// phone setup: open on purpose, a phone visits it before it has anything set up
	m.HandleFunc("GET /phone", w.phonePage)
	m.HandleFunc("GET /phone/ca.crt", w.phoneCA)
	m.HandleFunc("GET /phone/vault-sync-starter.zip", w.phoneStarter)
}

type ctxUser struct {
	User *User
	Sess *Session
}

type handler func(http.ResponseWriter, *http.Request, ctxUser)

func secureReq(r *http.Request) bool {
	return r.TLS != nil || r.Header.Get("X-Forwarded-Proto") == "https"
}

func (w *webUI) auth(h handler) http.HandlerFunc {
	return func(rw http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("avs_session")
		var cu ctxUser
		if err == nil {
			w.s.st.View(func(st *State) {
				if se := st.Sessions[c.Value]; se != nil && time.Now().Before(se.Expires) {
					if u := st.Users[se.UserID]; u != nil && !u.Disabled && u.Role == "admin" {
						uc, sc := *u, *se
						cu = ctxUser{&uc, &sc}
					}
				}
			})
		}
		if cu.User == nil {
			http.Redirect(rw, r, "/login", http.StatusSeeOther)
			return
		}
		if r.Method == http.MethodPost {
			r.ParseForm()
			if subtle.ConstantTimeCompare([]byte(r.PostForm.Get("csrf")), []byte(cu.Sess.CSRF)) != 1 {
				http.Error(rw, "form expired; go back and reload the page", http.StatusForbidden)
				return
			}
		}
		rw.Header().Set("Cache-Control", "no-store")
		h(rw, r, cu)
	}
}

type pageData struct {
	Title   string
	Page    string
	User    *User
	CSRF    string
	Msg     string
	Err     string
	Version string
	Pending int
	Update  bool
	Locked  bool
	D       any
}

func (w *webUI) render(rw http.ResponseWriter, r *http.Request, cu ctxUser, page, title string, d any) {
	pd := pageData{Title: title, Page: page, Msg: r.URL.Query().Get("msg"), Err: r.URL.Query().Get("err"), Version: Version, Update: updateAvailable(), D: d}
	if cu.User != nil {
		pd.User = cu.User
		pd.CSRF = cu.Sess.CSRF
		exists, unlocked, _, _ := w.s.escrowState()
		pd.Locked = exists && !unlocked
	}
	w.s.st.View(func(st *State) {
		for _, dv := range st.Devices {
			if dv.Status == "pending" {
				pd.Pending++
			}
		}
	})
	rw.Header().Set("Content-Type", "text/html; charset=utf-8")
	if err := w.pages[page].ExecuteTemplate(rw, "layout.html", pd); err != nil {
		http.Error(rw, err.Error(), 500)
	}
}

func back(rw http.ResponseWriter, r *http.Request, path, msg string, err error) {
	if !strings.HasPrefix(path, "/") || strings.HasPrefix(path, "//") {
		path = "/"
	}
	q := url.Values{}
	if err != nil {
		q.Set("err", err.Error())
	} else if msg != "" {
		q.Set("msg", msg)
	}
	http.Redirect(rw, r, path+"?"+q.Encode(), http.StatusSeeOther)
}

// ---- login ----

func (w *webUI) loginPage(rw http.ResponseWriter, r *http.Request) {
	var n int
	w.s.st.View(func(st *State) { n = len(st.Users) })
	w.render(rw, r, ctxUser{}, "login", "Sign in", map[string]any{"NoUsers": n == 0})
}

func (w *webUI) loginPost(rw http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	if !w.s.limit.allow(ip) {
		back(rw, r, "/login", "", fmt.Errorf("too many failed attempts; wait 15 minutes"))
		return
	}
	r.ParseForm()
	name, pw := r.PostForm.Get("username"), r.PostForm.Get("password")
	var u *User
	w.s.st.View(func(st *State) {
		for _, x := range st.Users {
			if strings.EqualFold(x.Username, name) {
				c := *x
				u = &c
			}
		}
	})
	ok := false
	if u == nil {
		checkPassword(dummyHash, pw)
	} else {
		ok = checkPassword(u.PwHash, pw) && !u.Disabled && u.Role == "admin"
	}
	if !ok {
		w.s.limit.fail(ip)
		w.s.st.Audit(name, "login.fail", ip)
		back(rw, r, "/login", "", fmt.Errorf("wrong username or password, or not an admin"))
		return
	}
	if err := w.s.unlockEscrow(u, pw); err != nil {
		log.Printf("escrow unlock for %s: %v", u.Username, err)
	}
	se := &Session{Token: randToken(32), UserID: u.ID, CSRF: randToken(16), Expires: time.Now().Add(12 * time.Hour)}
	w.s.st.Update(func(st *State) error {
		st.Sessions[se.Token] = se
		w.s.st.auditLocked(u.Username, "login", ip)
		return nil
	})
	http.SetCookie(rw, &http.Cookie{Name: "avs_session", Value: se.Token, Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: secureReq(r), Expires: se.Expires})
	http.Redirect(rw, r, "/", http.StatusSeeOther)
}

func (w *webUI) logout(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	w.s.st.Update(func(st *State) error { delete(st.Sessions, cu.Sess.Token); return nil })
	http.SetCookie(rw, &http.Cookie{Name: "avs_session", Value: "", Path: "/", MaxAge: -1})
	http.Redirect(rw, r, "/login", http.StatusSeeOther)
}

// ---- dashboard ----

type vaultRow struct {
	V       Vault
	Stats   VaultStats
	Members int
	Users   []accessRow
}

type accessRow struct {
	UserID, Username, Mode string
}

type deviceRow struct {
	D        Device
	Username string
	Vault    string
	Online   bool
}

func (w *webUI) vaultRows() []vaultRow {
	out := []vaultRow{}
	w.s.st.View(func(st *State) {
		for _, v := range st.Vaults {
			vr := vaultRow{V: *v, Members: len(membersLocked(st, v))}
			for uid, m := range v.Access {
				if u := st.Users[uid]; u != nil {
					vr.Users = append(vr.Users, accessRow{uid, u.Username, m})
				}
			}
			sort.Slice(vr.Users, func(i, j int) bool { return vr.Users[i].Username < vr.Users[j].Username })
			out = append(out, vr)
		}
	})
	for i := range out {
		out[i].Stats = w.s.st.Stats(out[i].V.ID)
	}
	sort.Slice(out, func(i, j int) bool { return strings.ToLower(out[i].V.Name) < strings.ToLower(out[j].V.Name) })
	return out
}

func (w *webUI) deviceRows() []deviceRow {
	out := []deviceRow{}
	w.s.st.View(func(st *State) {
		for _, d := range st.Devices {
			r := deviceRow{D: *d, Online: time.Since(d.LastSeen) < 2*time.Minute}
			if u := st.Users[d.UserID]; u != nil {
				r.Username = u.Username
			}
			if v := st.Vaults[d.VaultID]; v != nil {
				r.Vault = v.Name
			}
			out = append(out, r)
		}
	})
	order := map[string]int{"pending": 0, "approved": 1, "denied": 2, "revoked": 3}
	sort.Slice(out, func(i, j int) bool {
		if order[out[i].D.Status] != order[out[j].D.Status] {
			return order[out[i].D.Status] < order[out[j].D.Status]
		}
		return out[i].D.LastSeen.After(out[j].D.LastSeen)
	})
	return out
}

func (w *webUI) dashboard(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	vaults := w.vaultRows()
	devices := w.deviceRows()
	var total int64
	for _, v := range vaults {
		total += v.Stats.Bytes
	}
	online := 0
	pending := []deviceRow{}
	for _, d := range devices {
		if d.Online && d.D.Status == "approved" {
			online++
		}
		if d.D.Status == "pending" {
			pending = append(pending, d)
		}
	}
	w.render(rw, r, cu, "dashboard", "Dashboard", map[string]any{
		"Vaults": vaults, "Devices": devices, "Online": online, "PendingList": pending,
		"Total": total, "Fingerprint": fingerprint(w.s.mk.Pub()),
	})
}

// ---- users ----

func (w *webUI) usersPage(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	type row struct {
		U       User
		Devices int
		Vaults  []string
	}
	rows := []row{}
	w.s.st.View(func(st *State) {
		for _, u := range st.Users {
			rr := row{U: *u}
			for _, d := range st.Devices {
				if d.UserID == u.ID && d.Status == "approved" {
					rr.Devices++
				}
			}
			for _, v := range st.Vaults {
				if m := v.Access[u.ID]; m != "" {
					rr.Vaults = append(rr.Vaults, v.Name+" ("+m+")")
				}
			}
			sort.Strings(rr.Vaults)
			rows = append(rows, rr)
		}
	})
	sort.Slice(rows, func(i, j int) bool { return strings.ToLower(rows[i].U.Username) < strings.ToLower(rows[j].U.Username) })
	w.render(rw, r, cu, "users", "Users", map[string]any{"Users": rows, "Me": cu.User.ID})
}

// flagUserVaultsLocked marks every vault where the user has member devices for a key roll.
func flagUserVaultsLocked(st *State, userID string) {
	for _, v := range st.Vaults {
		for _, m := range membersLocked(st, v) {
			if m.UserID == userID && v.Initialized {
				v.RotationNeeded = true
			}
		}
	}
}

func (w *webUI) usersPost(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	f := r.PostForm
	act, id := f.Get("action"), f.Get("id")
	actor := cu.User.Username
	var msg string
	err := w.s.st.Update(func(st *State) error {
		switch act {
		case "create":
			name, pw, role := strings.TrimSpace(f.Get("username")), f.Get("password"), f.Get("role")
			if !nameRe.MatchString(name) {
				return fmt.Errorf("username: 1-64 letters, digits, . _ @ -")
			}
			if len(pw) < 10 {
				return fmt.Errorf("password must be at least 10 characters")
			}
			if role != "admin" {
				role = "user"
			}
			for _, u := range st.Users {
				if strings.EqualFold(u.Username, name) {
					return fmt.Errorf("that username is taken")
				}
			}
			u := &User{ID: newID(), Username: name, PwHash: hashPassword(pw), Role: role, Created: time.Now().UTC()}
			st.Users[u.ID] = u
			if role == "admin" {
				w.s.sealForLocked(st, u.ID, pw)
			}
			w.s.st.auditLocked(actor, "user.create", name+" ("+role+")")
			msg = "User " + name + " added."
			return nil
		}
		u := st.Users[id]
		if u == nil {
			return fmt.Errorf("no such user")
		}
		admins := 0
		for _, x := range st.Users {
			if x.Role == "admin" && !x.Disabled {
				admins++
			}
		}
		lastAdmin := u.Role == "admin" && !u.Disabled && admins <= 1
		switch act {
		case "disable":
			if u.ID == cu.User.ID || lastAdmin {
				return fmt.Errorf("you can't disable yourself or the last admin")
			}
			flagUserVaultsLocked(st, u.ID)
			u.Disabled = true
			if st.Escrow != nil {
				delete(st.Escrow.Seals, u.ID)
			}
			for k, se := range st.Sessions {
				if se.UserID == u.ID {
					delete(st.Sessions, k)
				}
			}
			msg = u.Username + " disabled. Vaults they used will get a new key."
		case "enable":
			u.Disabled = false
			msg = u.Username + " enabled."
		case "role":
			role := f.Get("role")
			if role != "admin" && role != "user" {
				return fmt.Errorf("bad role")
			}
			if role == "user" && lastAdmin {
				return fmt.Errorf("can't demote the last admin")
			}
			u.Role = role
			if role == "user" && st.Escrow != nil {
				delete(st.Escrow.Seals, u.ID)
			}
			msg = u.Username + " is now " + role + "."
		case "reset":
			pw := f.Get("password")
			if len(pw) < 10 {
				return fmt.Errorf("password must be at least 10 characters")
			}
			u.PwHash = hashPassword(pw)
			if u.Role == "admin" {
				w.s.sealForLocked(st, u.ID, pw)
			}
			for k, se := range st.Sessions {
				if se.UserID == u.ID && se.Token != cu.Sess.Token {
					delete(st.Sessions, k)
				}
			}
			msg = "Password changed for " + u.Username + "."
		case "delete":
			if u.ID == cu.User.ID || lastAdmin {
				return fmt.Errorf("you can't delete yourself or the last admin")
			}
			flagUserVaultsLocked(st, u.ID)
			for _, d := range st.Devices {
				if d.UserID == u.ID && d.Status != "revoked" {
					w.s.revokeLocked(st, d, "user deleted")
				}
			}
			for _, v := range st.Vaults {
				delete(v.Access, u.ID)
			}
			for k, se := range st.Sessions {
				if se.UserID == u.ID {
					delete(st.Sessions, k)
				}
			}
			delete(st.Users, u.ID)
			if st.Escrow != nil {
				delete(st.Escrow.Seals, u.ID)
			}
			msg = u.Username + " deleted and their devices revoked."
		default:
			return fmt.Errorf("unknown action")
		}
		w.s.st.auditLocked(actor, "user."+act, u.Username)
		return nil
	})
	go w.s.escrowSweep()
	back(rw, r, "/users", msg, err)
}

// ---- vaults ----

func (w *webUI) vaultsPage(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	type ur struct{ ID, Username string }
	users := []ur{}
	w.s.st.View(func(st *State) {
		for _, u := range st.Users {
			users = append(users, ur{u.ID, u.Username})
		}
	})
	sort.Slice(users, func(i, j int) bool { return users[i].Username < users[j].Username })
	w.render(rw, r, cu, "vaults", "Vaults", map[string]any{"Vaults": w.vaultRows(), "Users": users})
}

func (w *webUI) vaultsPost(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	f := r.PostForm
	act, id := f.Get("action"), f.Get("id")
	actor := cu.User.Username
	var msg string
	var deleteID string
	err := w.s.st.Update(func(st *State) error {
		switch act {
		case "create":
			name := strings.TrimSpace(f.Get("name"))
			if name == "" || len(name) > 80 {
				return fmt.Errorf("vault name must be 1-80 characters")
			}
			for _, v := range st.Vaults {
				if strings.EqualFold(v.Name, name) {
					return fmt.Errorf("a vault with that name exists")
				}
			}
			v := &Vault{ID: newID(), Name: name, Created: time.Now().UTC(), Access: map[string]string{}}
			if err := w.s.st.loadLog(v.ID); err != nil {
				return err
			}
			st.Vaults[v.ID] = v
			w.s.st.auditLocked(actor, "vault.create", name)
			msg = "Vault " + name + " created. Give users access below."
			return nil
		}
		v := st.Vaults[id]
		if v == nil {
			return fmt.Errorf("no such vault")
		}
		switch act {
		case "delete":
			if f.Get("confirm") != v.Name {
				return fmt.Errorf("type the vault name exactly to delete it")
			}
			for _, d := range st.Devices {
				if d.VaultID == v.ID {
					d.VaultID = ""
				}
			}
			delete(st.Vaults, v.ID)
			deleteID = v.ID
			msg = "Vault " + v.Name + " and all its stored data deleted."
		case "access":
			uid, mode := f.Get("user"), f.Get("mode")
			u := st.Users[uid]
			if u == nil {
				return fmt.Errorf("pick a user")
			}
			switch mode {
			case "rw", "ro":
				v.Access[uid] = mode
				msg = fmt.Sprintf("%s now has %s access to %s.", u.Username, map[string]string{"rw": "read/write", "ro": "read-only"}[mode], v.Name)
			case "none":
				for _, m := range membersLocked(st, v) {
					if m.UserID == uid && v.Initialized {
						v.RotationNeeded = true
					}
				}
				delete(v.Access, uid)
				msg = u.Username + " removed from " + v.Name + ". The vault will get a new key."
			default:
				return fmt.Errorf("bad access mode")
			}
			w.s.st.auditLocked(actor, "vault.access", fmt.Sprintf("%s: %s = %s", v.Name, u.Username, mode))
			return nil
		default:
			return fmt.Errorf("unknown action")
		}
		w.s.st.auditLocked(actor, "vault."+act, v.Name)
		return nil
	})
	if err == nil && deleteID != "" {
		w.s.st.DeleteVaultData(deleteID)
	}
	go w.s.escrowSweep()
	back(rw, r, "/vaults", msg, err)
}

// ---- devices ----

func (w *webUI) devicesPage(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	w.render(rw, r, cu, "devices", "Devices", map[string]any{"Devices": w.deviceRows()})
}

func (w *webUI) devicesPost(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	_, escUnlocked, _, _ := w.s.escrowState() // read before taking the state lock below
	f := r.PostForm
	act, id := f.Get("action"), f.Get("id")
	actor := cu.User.Username
	var msg string
	err := w.s.st.Update(func(st *State) error {
		d := st.Devices[id]
		if d == nil {
			return fmt.Errorf("no such device")
		}
		switch act {
		case "approve":
			if u := st.Users[d.UserID]; u == nil || u.Disabled {
				return fmt.Errorf("the device's user is disabled or gone")
			}
			d.Status = "approved"
			d.StatusReason = ""
			d.ApprovalSig = w.s.mk.Sign(approvalMessage(d))
			msg = d.Name + " approved."
			if escUnlocked {
				msg += " It gets the vault key from the server within a few seconds."
			}
		case "deny":
			d.Status = "denied"
			d.ApprovalSig = ""
			msg = d.Name + " denied."
		case "revoke":
			w.s.revokeLocked(st, d, "revoked by "+actor)
			msg = d.Name + " revoked. Its vault gets a new key."
		case "rename":
			n := strings.TrimSpace(f.Get("name"))
			if n == "" || len(n) > 80 {
				return fmt.Errorf("name must be 1-80 characters")
			}
			d.Name = n
			msg = "Renamed."
		case "delete":
			if d.Status == "approved" {
				return fmt.Errorf("revoke the device before deleting it")
			}
			delete(st.Devices, d.ID)
			msg = d.Name + " removed from the list."
		default:
			return fmt.Errorf("unknown action")
		}
		w.s.st.auditLocked(actor, "device."+act, d.Name)
		return nil
	})
	go w.s.escrowSweep()
	back(rw, r, "/devices", msg, err)
}

// ---- keys ----

func (w *webUI) keysPage(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	exists, unlocked, by, since := w.s.escrowState()
	w.render(rw, r, cu, "keys", "Keys", map[string]any{
		"Pub": w.s.mk.Pub(), "Chain": w.s.mk.Chain(), "Vaults": w.vaultRows(),
		"EscExists": exists, "EscUnlocked": unlocked, "EscBy": by, "EscSince": since,
	})
}

func (w *webUI) keysPost(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	if r.PostForm.Get("action") == "unlock" {
		var u User
		w.s.st.View(func(st *State) { u = *st.Users[cu.User.ID] })
		if !checkPassword(u.PwHash, r.PostForm.Get("password")) {
			back(rw, r, r.PostForm.Get("back"), "", fmt.Errorf("wrong password"))
			return
		}
		if err := w.s.unlockEscrow(&u, r.PostForm.Get("password")); err != nil {
			back(rw, r, r.PostForm.Get("back"), "", err)
			return
		}
		if _, ok, _, _ := w.s.escrowState(); !ok {
			back(rw, r, r.PostForm.Get("back"), "", fmt.Errorf("your account has no key to the escrow yet; another admin has to sign in first"))
			return
		}
		back(rw, r, r.PostForm.Get("back"), "Vault keys unlocked. New computers get their key as soon as you approve them.", nil)
		return
	}
	if r.PostForm.Get("action") != "roll" {
		back(rw, r, "/keys", "", fmt.Errorf("unknown action"))
		return
	}
	if err := w.s.mk.Roll(); err != nil {
		back(rw, r, "/keys", "", err)
		return
	}
	n := 0
	w.s.st.Update(func(st *State) error {
		for _, d := range st.Devices {
			if d.Status == "approved" {
				d.ApprovalSig = w.s.mk.Sign(approvalMessage(d))
				n++
			}
		}
		if st.Escrow != nil {
			st.Escrow.Sig = w.s.mk.Sign(escrowMessage(st.Escrow.Pub))
		}
		w.s.st.auditLocked(cu.User.Username, "master.roll", "new fingerprint "+fingerprint(w.s.mk.Pub()))
		return nil
	})
	back(rw, r, "/keys", fmt.Sprintf("Master key rolled. %d device approvals re-signed; devices pick up the new key on their next sync.", n), nil)
}

// ---- settings ----

func (w *webUI) settingsPage(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	var s Settings
	w.s.st.View(func(st *State) { s = st.Settings })
	w.render(rw, r, cu, "settings", "Settings", map[string]any{
		"S": s, "HasToken": s.GitHubToken != "", "Listen": w.s.cfg.Listen, "DataDir": w.s.cfg.DataDir,
	})
}

func (w *webUI) settingsPost(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	f := r.PostForm
	atoi := func(k string, lo, hi int) (int, error) {
		var n int
		if _, err := fmt.Sscanf(f.Get(k), "%d", &n); err != nil || n < lo || n > hi {
			return 0, fmt.Errorf("%s must be a number from %d to %d", k, lo, hi)
		}
		return n, nil
	}
	err := w.s.st.Update(func(st *State) error {
		ret, err := atoi("retention_days", 1, 3650)
		if err != nil {
			return err
		}
		mx, err := atoi("max_file_mb", 1, 102400)
		if err != nil {
			return err
		}
		ina, err := atoi("inactivity_days", 0, 3650)
		if err != nil {
			return err
		}
		repo := strings.TrimSpace(f.Get("github_repo"))
		if repo != "" && strings.Count(repo, "/") != 1 {
			return fmt.Errorf("GitHub repo must look like owner/name")
		}
		st.Settings.RetentionDays, st.Settings.MaxFileMB, st.Settings.InactivityDays = ret, mx, ina
		st.Settings.GitHubRepo = repo
		if tok := strings.TrimSpace(f.Get("github_token")); tok != "" {
			st.Settings.GitHubToken = tok
		}
		if f.Get("clear_token") == "1" {
			st.Settings.GitHubToken = ""
		}
		w.s.st.auditLocked(cu.User.Username, "settings.save", "")
		return nil
	})
	back(rw, r, "/settings", "Settings saved.", err)
}

// ---- audit ----

func (w *webUI) auditPage(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	var list []AuditEntry
	w.s.st.View(func(st *State) {
		n := len(st.Audit)
		start := 0
		if n > 500 {
			start = n - 500
		}
		for i := n - 1; i >= start; i-- {
			list = append(list, st.Audit[i])
		}
	})
	w.render(rw, r, cu, "audit", "Audit log", map[string]any{"Entries": list})
}

// ---- plugin download ----

func (w *webUI) downloadPlugin(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	rw.Header().Set("Content-Type", "application/zip")
	rw.Header().Set("Content-Disposition", `attachment; filename="advanced-vault-sync.zip"`)
	zw := zip.NewWriter(rw)
	for _, n := range []string{"manifest.json", "main.js", "styles.css"} {
		b, err := fs.ReadFile(pluginFS, "plugin_dist/"+n)
		if err != nil {
			continue
		}
		fw, _ := zw.Create("advanced-vault-sync/" + n)
		fw.Write(b)
	}
	zw.Close()
}

// ---- phone setup ----

func portOf(listen string) string {
	if i := strings.LastIndex(listen, ":"); i >= 0 {
		return listen[i+1:]
	}
	return listen
}

func (w *webUI) phonePage(rw http.ResponseWriter, r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(r.Host); err == nil {
		host = h
	}
	d := map[string]any{"TLS": w.s.cfg.TLSListen != "" && w.s.tls != nil && len(w.s.tls.Names()) > 0, "HTTPPort": portOf(w.s.cfg.Listen)}
	if d["TLS"].(bool) {
		port := portOf(w.s.cfg.TLSListen)
		names := w.s.tls.Names()
		addrs := []string{}
		best := ""
		for _, n := range names {
			if n == "localhost" || n == "127.0.0.1" || strings.Contains(n, ":") {
				continue
			}
			a := "https://" + n + ":" + port
			addrs = append(addrs, a)
			if n == host {
				best = a
			}
		}
		if best == "" && len(addrs) > 0 {
			best = addrs[0]
		}
		d["Best"], d["Addrs"], d["CAFP"] = best, addrs, w.s.tls.CAFingerprint()
		d["HTTPAddr"] = "http://" + host + ":" + portOf(w.s.cfg.Listen)
	}
	var cu ctxUser
	if c, err := r.Cookie("avs_session"); err == nil {
		w.s.st.View(func(st *State) {
			if se := st.Sessions[c.Value]; se != nil && time.Now().Before(se.Expires) {
				if u := st.Users[se.UserID]; u != nil && !u.Disabled && u.Role == "admin" {
					uc, sc := *u, *se
					cu = ctxUser{&uc, &sc}
				}
			}
		})
	}
	w.render(rw, r, cu, "phone", "Phone setup", d)
}

func (w *webUI) phoneCA(rw http.ResponseWriter, r *http.Request) {
	if w.s.cfg.TLSListen == "" || w.s.tls == nil {
		http.NotFound(rw, r)
		return
	}
	rw.Header().Set("Content-Type", "application/x-x509-ca-cert")
	rw.Header().Set("Content-Disposition", `attachment; filename="Advanced-Vault-Sync-CA.crt"`)
	rw.Write(w.s.tls.CAPEM())
}

// phoneStarter is an empty vault with the plugin already in it and turned on,
// so a phone needs no access to hidden folders to install it.
func (w *webUI) phoneStarter(rw http.ResponseWriter, r *http.Request) {
	rw.Header().Set("Content-Type", "application/zip")
	rw.Header().Set("Content-Disposition", `attachment; filename="Vault-Sync-starter.zip"`)
	zw := zip.NewWriter(rw)
	for _, n := range []string{"manifest.json", "main.js", "styles.css"} {
		b, err := fs.ReadFile(pluginFS, "plugin_dist/"+n)
		if err != nil {
			continue
		}
		fw, _ := zw.CreateHeader(&zip.FileHeader{Name: "Vault Sync/.obsidian/plugins/advanced-vault-sync/" + n, Method: zip.Deflate, Modified: time.Now()})
		fw.Write(b)
	}
	fw, _ := zw.CreateHeader(&zip.FileHeader{Name: "Vault Sync/.obsidian/community-plugins.json", Method: zip.Deflate, Modified: time.Now()})
	fw.Write([]byte("[\n  \"advanced-vault-sync\"\n]"))
	zw.Close()
}
