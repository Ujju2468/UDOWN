package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

//go:embed index.html
var ui string
var home, root string
var mu sync.Mutex

type Settings struct {
	Smart, Private     bool
	Rate, Reserve, Max int64
}
type Record struct{ Name, Category, Format, Path, Time, User string }
type Job struct {
	Choice
	ID, Status string
	Done       int64
	Private    bool
	Created    time.Time
}
type State struct {
	Prefs   Settings
	History []Record
	Jobs    []*Job
	Inbox   []string
}

var db = State{Prefs: Settings{true, false, 0, 1, 2048}}
var options []Choice
var active string
var stop context.CancelFunc
var token = id()

func id() string { b := make([]byte, 16); rand.Read(b); return hex.EncodeToString(b) }
func protect(p string, b []byte) error {
	v, e := crypt(b, true)
	if e != nil {
		return e
	}
	if e = os.WriteFile(p+".tmp", v, 0600); e != nil {
		return e
	}
	return os.Rename(p+".tmp", p)
}
func read(p string) []byte { b, _ := os.ReadFile(p); v, _ := crypt(b, false); return v }
func persist() error {
	copyDB := db
	copyDB.Jobs = nil
	for _, j := range db.Jobs {
		if !j.Private {
			copyDB.Jobs = append(copyDB.Jobs, j)
		}
	}
	b, _ := json.Marshal(copyDB)
	return protect(filepath.Join(home, "state"), b)
}
func api(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; img-src data:")
	if r.URL.Path == "/" {
		io.WriteString(w, strings.ReplaceAll(ui, "SESSIONKEY", token))
		return
	}
	if r.Method != "POST" || r.Header.Get("X-Key") != token || r.Header.Get("Origin") != "http://"+r.Host {
		http.Error(w, "Denied", 403)
		return
	}
	var x struct {
		Action, URL, ID string
		Index           int
		Prefs           Settings
	}
	if json.NewDecoder(io.LimitReader(r.Body, 8192)).Decode(&x) != nil {
		return
	}
	send := func(v any) { json.NewEncoder(w).Encode(v) }
	fail := func(e error) { send(map[string]string{"error": e.Error()}) }
	switch x.Action {
	case "refresh":
		if e := refresh(); e != nil {
			fail(e)
			return
		}
		send(true)
		return
	case "health":
		if e := powershell(health, ""); e != nil {
			fail(e)
			return
		}
		send(true)
		return
	case "inspect":
		if _, e := check(x.URL); e != nil {
			fail(e)
			return
		}
		if e := reputation(strings.ToLower(mustHost(x.URL))); e != nil {
			fail(e)
			return
		}
		if e := powershell(health, ""); e != nil {
			fail(e)
			return
		}
		vs, e := inspect(x.URL)
		if e != nil {
			fail(e)
			return
		}
		mu.Lock()
		options = vs
		mu.Unlock()
		send(vs)
		return
	}
	mu.Lock()
	defer mu.Unlock()
	switch x.Action {
	case "state":
		send(map[string]any{"db": db, "root": root, "free": free(root), "ready": reputation("example.org") == nil, "phone": phoneInfo})
		return
	case "prefs":
		p := x.Prefs
		if p.Reserve < 1 || p.Reserve > 9999 || p.Max < 1 || p.Max > 100000 || p.Rate < 0 || p.Rate > 1000000 {
			fail(errors.New("Check your limits"))
			return
		}
		db.Prefs = p
	case "add":
		if x.Index < 0 || x.Index >= len(options) || options[x.Index].URL != x.URL {
			fail(errUnsafe)
			return
		}
		db.Jobs = append(db.Jobs, &Job{Choice: options[x.Index], ID: id(), Status: "Queued", Private: db.Prefs.Private, Created: time.Now()})
		options = nil
	case "clear":
		db.History = nil
	case "show":
		if x.Index >= 0 && x.Index < len(db.History) {
			reveal(db.History[x.Index].Path)
		}
		send(true)
		return
	case "phone":
		if e := togglePhone(); e != nil {
			fail(e)
			return
		}
	case "discard":
		for i, u := range db.Inbox {
			if x.URL == u {
				db.Inbox = append(db.Inbox[:i], db.Inbox[i+1:]...)
				break
			}
		}
	case "cancel", "pause", "retry":
		for i, j := range db.Jobs {
			if j.ID != x.ID {
				continue
			}
			if active == j.ID {
				stop()
			}
			switch x.Action {
			case "cancel":
				db.Jobs = append(db.Jobs[:i], db.Jobs[i+1:]...)
			case "pause":
				j.Status = "Paused"
			case "retry":
				if active != j.ID {
					j.Status = "Queued"
					j.Done = 0
				}
			}
			break
		}
	default:
		return
	}
	if persist() != nil {
		fail(errors.New("Could not save encrypted state"))
		return
	}
	send(true)
}
func mustHost(s string) string { u, _ := check(s); return u.Hostname() }
func run() {
	for {
		time.Sleep(350 * time.Millisecond)
		mu.Lock()
		var j *Job
		for _, v := range db.Jobs {
			if v.Status == "Queued" {
				j = v
				break
			}
		}
		if j == nil {
			mu.Unlock()
			continue
		}
		ctx, cancel := context.WithTimeout(context.Background(), 12*time.Hour)
		stop = cancel
		active = j.ID
		j.Status = "Checking"
		p := db.Prefs
		snapshot := *j
		mu.Unlock()
		e := transfer(ctx, j, snapshot, p)
		cancel()
		mu.Lock()
		active = ""
		if e != nil && j.Status != "Paused" {
			j.Status = e.Error()
		}
		persist()
		mu.Unlock()
	}
}
func guard(available, left, reserve int64) bool { return available >= left+(reserve<<30) }
func waitFor(n, rate int64) time.Duration {
	if rate == 0 {
		return 0
	}
	return time.Duration(float64(n) * 1e9 / float64(rate*1024))
}
func transfer(ctx context.Context, j *Job, s Job, p Settings) error {
	if !safeDir(root) || !safeDir(home) || filepath.VolumeName(root) != filepath.VolumeName(home) {
		return errors.New("Local NTFS profile required")
	}
	if e := powershell(health, ""); e != nil {
		return e
	}
	r, e := fetch(ctx, s.URL)
	if e != nil {
		return e
	}
	defer r.Body.Close()
	n := r.ContentLength
	if n <= 0 || n > p.Max<<20 || s.Size > 0 && s.Size != n {
		return errors.New("Unknown, changed or excessive file size")
	}
	b, e := io.ReadAll(io.LimitReader(r.Body, 512))
	if e != nil {
		return errUnsafe
	}
	v, e := identify(r.Request.URL, b, r.Header.Get("Content-Type"), n)
	if e != nil {
		return e
	}
	if v.Kind != s.Kind {
		return errUnsafe
	}
	if v.Ext == "pdf" {
		return errors.New("PDF blocked until active-content validation is available")
	}
	dest := root
	if p.Smart {
		dest = filepath.Join(root, v.Kind)
	}
	if os.MkdirAll(dest, 0700) != nil || !safeDir(dest) {
		return errUnsafe
	}
	f, e := os.CreateTemp(home, "stage-*.part")
	if e != nil {
		return errors.New("Cannot create staging file")
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	defer f.Close()
	mu.Lock()
	j.Size = n
	j.Status = "Receiving"
	mu.Unlock()
	start := time.Now()
	hash := sha256.New()
	var done int64
	reader := io.MultiReader(strings.NewReader(string(b)), r.Body)
	buf := make([]byte, 65536)
	for done < n {
		if !guard(free(root), n-done, p.Reserve) {
			return errors.New("Storage guard stopped transfer")
		}
		if reputation(r.Request.URL.Hostname()) != nil {
			return errFeed
		}
		k, e := reader.Read(buf)
		if k > 0 {
			if _, x := f.Write(buf[:k]); x != nil {
				return errors.New("Write failed")
			}
			hash.Write(buf[:k])
			done += int64(k)
			mu.Lock()
			j.Done = done
			mu.Unlock()
			select {
			case <-ctx.Done():
				return errUnsafe
			case <-time.After(waitFor(done, p.Rate) - time.Since(start)):
			}
		}
		if e != nil && done < n {
			return errors.New("Interrupted • retry from start")
		}
	}
	if done != n || f.Sync() != nil || f.Close() != nil {
		return errUnsafe
	}
	mu.Lock()
	if ctx.Err() != nil {
		mu.Unlock()
		return errUnsafe
	}
	j.Status = "Scanning"
	mu.Unlock()
	if os.WriteFile(tmp+":Zone.Identifier", []byte("[ZoneTransfer]\r\nZoneId=3\r\n"), 0600) != nil {
		return errUnsafe
	}
	if e := scan(tmp); e != nil {
		return e
	}
	file, e := os.Open(tmp)
	if e != nil {
		return errUnsafe
	}
	h := sha256.New()
	_, e = io.Copy(h, file)
	file.Close()
	if e != nil || !strings.EqualFold(hex.EncodeToString(hash.Sum(nil)), hex.EncodeToString(h.Sum(nil))) {
		return errUnsafe
	}
	mu.Lock()
	defer mu.Unlock()
	if ctx.Err() != nil || reputation(r.Request.URL.Hostname()) != nil || !safeDir(dest) || !guard(free(root), 0, p.Reserve) {
		return errUnsafe
	}
	target := filepath.Join(dest, v.Name)
	if _, e = os.Lstat(target); !os.IsNotExist(e) {
		target = filepath.Join(dest, s.ID[:8]+"_"+v.Name)
	}
	if os.Link(tmp, target) != nil {
		return errors.New("Could not release file on NTFS")
	}
	if !s.Private {
		db.History = append([]Record{{filepath.Base(target), v.Kind, v.Ext, target, time.Now().Format(time.RFC3339), os.Getenv("USERNAME")}}, db.History...)
	}
	for i, v := range db.Jobs {
		if v == j {
			db.Jobs = append(db.Jobs[:i], db.Jobs[i+1:]...)
			break
		}
	}
	return nil
}
func main() {
	lock()
	base, _ := os.UserHomeDir()
	home = filepath.Join(base, "AppData", "Local", "UDown")
	root = filepath.Join(base, "Downloads", "UDown")
	for _, p := range []string{home, root} {
		if os.MkdirAll(p, 0700) != nil {
			panic("Cannot open profile")
		}
	}
	if safeDir(home) {
		files, _ := filepath.Glob(filepath.Join(home, "stage-*.part"))
		for _, f := range files {
			os.Remove(f)
		}
	}
	if _, e := os.Stat(filepath.Join(home, "state")); e == nil {
		if json.Unmarshal(read(filepath.Join(home, "state")), &db) != nil {
			panic("Cannot read encrypted state. Preserve the profile for recovery.")
		}
	}
	var kept []*Job
	for _, j := range db.Jobs {
		if time.Since(j.Created) < 48*time.Hour {
			kept = append(kept, j)
		}
	}
	db.Jobs = kept
	var history []Record
	for _, row := range db.History {
		when, e := time.Parse(time.RFC3339, row.Time)
		if e == nil && time.Since(when) < 90*24*time.Hour {
			history = append(history, row)
		}
	}
	db.History = history
	for _, j := range db.Jobs {
		j.Status = "Recovered • restart required"
		j.Done = 0
	}
	if safeDir(home) {
		persist()
	}
	parse(read(filepath.Join(home, "rules")))
	l, e := net.Listen("tcp4", "127.0.0.1:0")
	if e != nil {
		panic(e)
	}
	go run()
	open("http://" + l.Addr().String() + "/")
	fmt.Println("Keep this window open. Close it to quit UDown.")
	http.Serve(l, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Host == l.Addr().String() {
			api(w, r)
		}
	}))
}
