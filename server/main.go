package main

import (
	"bufio"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"
)

// Version is set at build time with -ldflags "-X main.Version=v1.2.3".
var Version = "dev"

//go:embed all:plugin_dist
var pluginFS embed.FS

//go:embed web
var webFS embed.FS

type Config struct {
	Listen      string   `json:"listen"`
	DataDir     string   `json:"data_dir"`
	GitHubToken string   `json:"github_token,omitempty"` // seeds the Settings page on first run
	TLSListen   string   `json:"tls_listen,omitempty"`   // HTTPS for phones, e.g. ":8791"; empty = off
	TLSNames    []string `json:"tls_names,omitempty"`    // extra names/addresses for the HTTPS certificate
}

type Server struct {
	cfg     Config
	cfgPath string
	st      *Store
	mk      *MasterKey
	nonces  *nonceCache
	limit   *limiter
	dirty   bool
	web     *webUI
	esc     escrowMem
	sweepMu sync.Mutex
	tls     *tlsManager
}

func loadConfig(path string) (Config, error) {
	c := Config{Listen: ":8790", DataDir: "/var/lib/advanced-vault-sync"}
	b, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	err = json.Unmarshal(b, &c)
	return c, err
}

func usage() {
	fmt.Fprintf(os.Stderr, `Advanced Vault Sync Server %s

Usage:
  avs-server serve          [-config FILE]   run the server
  avs-server setup          [-config FILE]   create the first admin (asks for name and password)
  avs-server reset-password [-config FILE] -user NAME
  avs-server fingerprint    [-config FILE]   print the master key fingerprint
  avs-server version
`, Version)
}

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	fsx := flag.NewFlagSet(cmd, flag.ExitOnError)
	cfgPath := fsx.String("config", "/etc/advanced-vault-sync/config.json", "config file")
	userName := fsx.String("user", "", "username")
	fsx.Parse(os.Args[2:])

	switch cmd {
	case "version":
		fmt.Println(Version)
		return
	case "serve", "setup", "reset-password", "fingerprint":
	default:
		usage()
		os.Exit(2)
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		log.Fatalf("config %s: %v", *cfgPath, err)
	}
	st, err := OpenStore(cfg.DataDir)
	if err != nil {
		log.Fatalf("data folder: %v", err)
	}
	switch cmd {
	case "setup":
		if err := setupAdmin(st); err != nil {
			log.Fatal(err)
		}
		return
	case "reset-password":
		if err := resetPassword(st, *userName); err != nil {
			log.Fatal(err)
		}
		return
	}
	mk, err := LoadMasterKey(cfg.DataDir)
	if err != nil {
		log.Fatalf("master key: %v", err)
	}
	if cmd == "fingerprint" {
		fmt.Println(fingerprint(mk.Pub()))
		return
	}
	if cfg.GitHubToken != "" {
		st.Update(func(s *State) error {
			if s.Settings.GitHubToken == "" {
				s.Settings.GitHubToken = cfg.GitHubToken
			}
			return nil
		})
	}
	s := &Server{cfg: cfg, cfgPath: *cfgPath, st: st, mk: mk,
		nonces: &nonceCache{seen: map[string]time.Time{}},
		limit:  &limiter{fails: map[string][]time.Time{}}}
	s.web = newWebUI(s)
	s.serve()
}

func (s *Server) routes() *http.ServeMux {
	m := http.NewServeMux()
	m.HandleFunc("GET /api/v1/info", s.apiInfo)
	m.HandleFunc("POST /api/v1/register", s.apiRegister)
	m.HandleFunc("GET /api/v1/device", s.apiDevice)
	m.HandleFunc("GET /api/v1/vaults", s.apiVaults)
	m.HandleFunc("POST /api/v1/vaults/{id}/join", s.apiJoin)
	m.HandleFunc("POST /api/v1/vaults/{id}/init", s.apiInit)
	m.HandleFunc("GET /api/v1/vaults/{id}/keys", s.apiKeys)
	m.HandleFunc("POST /api/v1/vaults/{id}/keys", s.apiPostKeys)
	m.HandleFunc("GET /api/v1/vaults/{id}/members", s.apiMembers)
	m.HandleFunc("GET /api/v1/vaults/{id}/changes", s.apiChanges)
	m.HandleFunc("GET /api/v1/vaults/{id}/wait", s.apiWait)
	m.HandleFunc("PUT /api/v1/vaults/{id}/files/{file}", s.apiPut)
	m.HandleFunc("PUT /api/v1/vaults/{id}/chunks/{hash}", s.apiPutChunk)
	m.HandleFunc("GET /api/v1/vaults/{id}/files/{file}/history", s.apiHistory)
	m.HandleFunc("GET /api/v1/vaults/{id}/deleted", s.apiDeleted)
	m.HandleFunc("GET /api/v1/vaults/{id}/blobs/{hash}", s.apiBlob)
	m.HandleFunc("GET /api/v1/plugin/manifest", s.apiPluginManifest)
	m.HandleFunc("GET /api/v1/plugin/files/{name}", s.apiPluginFile)
	s.web.routes(m)
	return m
}

func (s *Server) serve() {
	handler := securityHeaders(s.routes())
	srv := &http.Server{
		Addr:              s.cfg.Listen,
		Handler:           handler,
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       120 * time.Second,
	}
	s.tls = &tlsManager{dir: s.cfg.DataDir, extra: s.cfg.TLSNames}
	if s.cfg.TLSListen != "" {
		if err := s.tls.ensure(); err != nil {
			log.Printf("HTTPS for phones is off: %v", err)
		} else {
			tsrv := &http.Server{
				Addr:              s.cfg.TLSListen,
				Handler:           handler,
				ReadHeaderTimeout: 10 * time.Second,
				IdleTimeout:       120 * time.Second,
				TLSConfig:         &tls.Config{GetCertificate: s.tls.getCertificate, MinVersion: tls.VersionTLS12},
			}
			go func() {
				log.Printf("HTTPS for phones on %s (certificate covers: %s)", s.cfg.TLSListen, strings.Join(s.tls.Names(), ", "))
				if err := tsrv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
					log.Printf("HTTPS for phones stopped: %v", err)
				}
			}()
			go func() { // renew the certificate and follow address changes
				for range time.Tick(6 * time.Hour) {
					if err := s.tls.ensure(); err != nil {
						log.Printf("HTTPS certificate: %v", err)
					}
				}
			}()
		}
	}
	go s.background()
	go s.autoCheck()
	go func() {
		ch := make(chan os.Signal, 1)
		signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
		<-ch
		s.flush()
		srv.Close()
	}()
	var users int
	s.st.View(func(st *State) { users = len(st.Users) })
	log.Printf("Advanced Vault Sync Server %s listening on %s (data: %s)", Version, s.cfg.Listen, s.cfg.DataDir)
	log.Printf("master key fingerprint: %s", fingerprint(s.mk.Pub()))
	if users == 0 {
		log.Printf("no users yet: run 'avs-server setup' to create the first admin")
	}
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func securityHeaders(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			w.Header().Set("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; form-action 'self'; frame-ancestors 'none'")
		}
		h.ServeHTTP(w, r)
	})
}

func (s *Server) flush() {
	s.st.mu.Lock()
	if s.dirty {
		s.st.saveLocked()
		s.dirty = false
	}
	s.st.mu.Unlock()
}

// background saves last-seen times, expires sessions and prunes old history.
func (s *Server) background() {
	t := time.NewTicker(20 * time.Second)
	lastPrune := time.Time{}
	for range t.C {
		s.escrowSweep()
		s.flush()
		now := time.Now()
		s.st.mu.Lock()
		for k, se := range s.st.S.Sessions {
			if now.After(se.Expires) {
				delete(s.st.S.Sessions, k)
				s.dirty = true
			}
		}
		s.st.mu.Unlock()
		if now.Sub(lastPrune) > 6*time.Hour {
			lastPrune = now
			var days int
			var ids []string
			s.st.View(func(st *State) {
				days = st.Settings.RetentionDays
				for id := range st.Vaults {
					ids = append(ids, id)
				}
			})
			for _, id := range ids {
				if n, err := s.st.Prune(id, time.Duration(days)*24*time.Hour); err != nil {
					log.Printf("prune %s: %v", id, err)
				} else if n > 0 {
					log.Printf("pruned %d old versions from vault %s", n, id)
				}
			}
		}
	}
}

// ---- CLI helpers ----

var stdin = bufio.NewReader(os.Stdin)

func readLine(prompt string) string {
	fmt.Print(prompt)
	s, _ := stdin.ReadString('\n')
	return strings.TrimSpace(s)
}

func readPassword(prompt string) string {
	// hide typing when stdin is a terminal (stty is on every Ubuntu box)
	off := exec.Command("stty", "-echo")
	off.Stdin = os.Stdin
	hidden := off.Run() == nil
	line := readLine(prompt)
	if hidden {
		on := exec.Command("stty", "echo")
		on.Stdin = os.Stdin
		on.Run()
		fmt.Println()
	}
	return line
}

func setupAdmin(st *Store) error {
	var n int
	st.View(func(s *State) { n = len(s.Users) })
	if n > 0 {
		fmt.Println("An admin already exists. Use the web page to add users, or reset-password.")
		return nil
	}
	name := readLine("First admin username: ")
	if !nameRe.MatchString(name) {
		return errors.New("username: 1-64 letters, digits, . _ @ -")
	}
	var pw string
	for {
		pw = readPassword("Password (10+ characters): ")
		if len(pw) < 10 {
			fmt.Println("Too short.")
			continue
		}
		if readPassword("Type it again: ") != pw {
			fmt.Println("Didn't match.")
			continue
		}
		break
	}
	return st.Update(func(s *State) error {
		u := &User{ID: newID(), Username: name, PwHash: hashPassword(pw), Role: "admin", Created: time.Now().UTC()}
		s.Users[u.ID] = u
		st.auditLocked("setup", "user.create", name+" (admin)")
		fmt.Printf("Admin %s created.\n", name)
		return nil
	})
}

func resetPassword(st *Store, name string) error {
	var pw string
	for {
		pw = readPassword("New password (10+ characters): ")
		if len(pw) >= 10 && readPassword("Type it again: ") == pw {
			break
		}
		fmt.Println("Too short or didn't match.")
	}
	return st.Update(func(s *State) error {
		for _, u := range s.Users {
			if strings.EqualFold(u.Username, name) {
				u.PwHash = hashPassword(pw)
				if s.Escrow != nil {
					delete(s.Escrow.Seals, u.ID) // sealed with the old password
				}
				for k, se := range s.Sessions {
					if se.UserID == u.ID {
						delete(s.Sessions, k)
					}
				}
				st.auditLocked("cli", "user.reset_password", u.Username)
				fmt.Println("Password changed.")
				return nil
			}
		}
		return fmt.Errorf("no user named %q", name)
	})
}
