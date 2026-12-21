package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"sync"
	"time"
)

type ghAsset struct {
	Name string `json:"name"`
	URL  string `json:"url"` // API URL; works for private repos with a token
	Size int64  `json:"size"`
}

type ghRelease struct {
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	PublishedAt time.Time `json:"published_at"`
	Assets      []ghAsset `json:"assets"`
}

const (
	updaterScript = "/usr/local/lib/advanced-vault-sync/update.sh"
	updaterLog    = "/var/log/advanced-vault-sync/update.log"
)

func hasUpdater() bool {
	_, err := os.Stat(updaterScript)
	return err == nil
}

// updaterLogTail returns the last lines of the updater's log, if there is one.
func updaterLogTail() string {
	b, err := os.ReadFile(updaterLog)
	if err != nil {
		return ""
	}
	lines := strings.Split(strings.TrimRight(string(b), "\n"), "\n")
	if len(lines) > 40 {
		lines = lines[len(lines)-40:]
	}
	return strings.Join(lines, "\n")
}

// requestUpdate asks the root updater (installed by install.sh) to run that
// release's installer. The server itself only writes the version name.
func (s *Server) requestUpdate(tag string) error {
	if !regexp.MustCompile(`^v[0-9]+\.[0-9]+\.[0-9]+([.-][0-9A-Za-z.]+)?$`).MatchString(tag) {
		return fmt.Errorf("release name %q isn't a version like v1.2.3", tag)
	}
	p := filepath.Join(s.cfg.DataDir, "update-request")
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(tag+"\n"), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, p)
}

// autoCheck looks for a new release twice a day so the web page can show it.
func (s *Server) autoCheck() {
	time.Sleep(30 * time.Second)
	for {
		if rel, err := s.checkLatest(); err == nil {
			updMu.Lock()
			lastCheck, lastRel, lastErr = time.Now(), rel, ""
			updMu.Unlock()
		}
		time.Sleep(12 * time.Hour)
	}
}

func updateAvailable() bool {
	updMu.Lock()
	defer updMu.Unlock()
	return lastRel != nil && lastRel.TagName != Version && Version != "dev"
}

var (
	updMu      sync.Mutex
	lastCheck  time.Time
	lastRel    *ghRelease
	lastErr    string
	installing bool
)

func (s *Server) ghGet(url, accept string) (*http.Response, error) {
	var repoTok string
	s.st.View(func(st *State) { repoTok = st.Settings.GitHubToken })
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Accept", accept)
	req.Header.Set("User-Agent", "advanced-vault-sync-server/"+Version)
	if repoTok != "" {
		req.Header.Set("Authorization", "Bearer "+repoTok)
	}
	c := &http.Client{Timeout: 5 * time.Minute}
	return c.Do(req)
}

func (s *Server) checkLatest() (*ghRelease, error) {
	var repo string
	s.st.View(func(st *State) { repo = st.Settings.GitHubRepo })
	if repo == "" {
		return nil, errors.New("set the GitHub repo on the Settings page first")
	}
	resp, err := s.ghGet("https://api.github.com/repos/"+repo+"/releases/latest", "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode == 404 {
		return nil, errors.New("no release found (a private repo needs a GitHub token on the Settings page)")
	}
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("GitHub answered %s", resp.Status)
	}
	var rel ghRelease
	if err := json.NewDecoder(resp.Body).Decode(&rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

func (s *Server) download(a ghAsset) ([]byte, error) {
	resp, err := s.ghGet(a.URL, "application/octet-stream")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("download %s: %s", a.Name, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 200*1024*1024))
}

// installRelease downloads this machine's server binary, checks it against
// checksums.txt and swaps it in. systemd restarts the service afterwards.
func (s *Server) installRelease(rel *ghRelease) error {
	want := "avs-server-linux-" + runtime.GOARCH
	var bin, sums *ghAsset
	for i := range rel.Assets {
		switch rel.Assets[i].Name {
		case want:
			bin = &rel.Assets[i]
		case "checksums.txt":
			sums = &rel.Assets[i]
		}
	}
	if bin == nil || sums == nil {
		return fmt.Errorf("release %s has no %s or checksums.txt", rel.TagName, want)
	}
	sumData, err := s.download(*sums)
	if err != nil {
		return err
	}
	expect := ""
	sc := bufio.NewScanner(bytes.NewReader(sumData))
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) == 2 && strings.TrimPrefix(f[1], "*") == want {
			expect = f[0]
		}
	}
	if expect == "" {
		return fmt.Errorf("checksums.txt has no line for %s", want)
	}
	data, err := s.download(*bin)
	if err != nil {
		return err
	}
	if sha256hex(data) != expect {
		return errors.New("downloaded file doesn't match its checksum; not installing")
	}
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	exe, _ = filepath.EvalSymlinks(exe)
	tmp := exe + ".new"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return fmt.Errorf("can't write next to %s: %w", exe, err)
	}
	os.Rename(exe, exe+".old")
	if err := os.Rename(tmp, exe); err != nil {
		os.Rename(exe+".old", exe)
		return err
	}
	return nil
}

func (s *Server) updatesPage(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	updMu.Lock()
	d := map[string]any{
		"Current": Version, "Plugin": s.pluginVersion(), "Checked": lastCheck, "Rel": lastRel, "CheckErr": lastErr,
		"Arch": runtime.GOARCH, "Installing": installing,
		"Newer":   lastRel != nil && lastRel.TagName != Version,
		"Updater": hasUpdater(), "Log": updaterLogTail(),
	}
	updMu.Unlock()
	s.web.render(rw, r, cu, "updates", "Updates", d)
}

func (s *Server) updatesPost(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	switch r.PostForm.Get("action") {
	case "check":
		rel, err := s.checkLatest()
		updMu.Lock()
		lastCheck = time.Now()
		lastRel = rel
		lastErr = ""
		if err != nil {
			lastErr = err.Error()
		}
		updMu.Unlock()
		back(rw, r, "/updates", "", nil)
	case "update-now":
		// one click: check GitHub, then install if there's something newer
		rel, err := s.checkLatest()
		updMu.Lock()
		lastCheck, lastRel, lastErr = time.Now(), rel, ""
		if err != nil {
			lastErr = err.Error()
		}
		updMu.Unlock()
		if err != nil {
			back(rw, r, "/updates", "", err)
			return
		}
		if rel.TagName == Version {
			back(rw, r, "/updates", "Already on the newest version ("+Version+").", nil)
			return
		}
		fallthrough
	case "install":
		updMu.Lock()
		rel := lastRel
		if installing || rel == nil {
			updMu.Unlock()
			back(rw, r, "/updates", "", errors.New("check for updates first"))
			return
		}
		if hasUpdater() {
			updMu.Unlock()
			if err := s.requestUpdate(rel.TagName); err != nil {
				back(rw, r, "/updates", "", err)
				return
			}
			s.st.Audit(cu.User.Username, "server.update", Version+" → "+rel.TagName+" (requested)")
			back(rw, r, "/updates", "Update to "+rel.TagName+" started. The server restarts by itself in about a minute; then reload this page.", nil)
			return
		}
		// no updater (a hand-made install): swap the binary in place instead
		installing = true
		updMu.Unlock()
		err := s.installRelease(rel)
		updMu.Lock()
		installing = false
		updMu.Unlock()
		if err != nil {
			back(rw, r, "/updates", "", err)
			return
		}
		s.st.Audit(cu.User.Username, "server.update", Version+" → "+rel.TagName)
		back(rw, r, "/updates", "Installed "+rel.TagName+". The server is restarting; reload this page in a few seconds.", nil)
		go func() {
			time.Sleep(time.Second)
			s.flush()
			log.Printf("restarting into %s", rel.TagName)
			os.Exit(0) // systemd (Restart=always) starts the new binary
		}()
	default:
		back(rw, r, "/updates", "", errors.New("unknown action"))
	}
}

// wire the update handlers onto webUI
func (w *webUI) updatesPage(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	w.s.updatesPage(rw, r, cu)
}
func (w *webUI) updatesPost(rw http.ResponseWriter, r *http.Request, cu ctxUser) {
	w.s.updatesPost(rw, r, cu)
}
