package main

import (
	"bytes"
	"context"
	"errors"
	"golang.org/x/net/html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

var errUnsafe = errors.New("Not safe for your system. Link blocked.")
var errFeed = errors.New("Threat list missing or expired. Refresh in Security.")
var feed struct {
	sync.RWMutex
	names []string
	date  time.Time
}

func parse(b []byte) error {
	var d time.Time
	var count int
	var names []string
	for _, s := range strings.Split(string(b), "\n") {
		s = strings.TrimSpace(s)
		if strings.HasPrefix(s, "# Last modified: ") {
			d, _ = time.Parse("02 Jan 2006 15:04 MST", s[17:])
		}
		if strings.HasPrefix(s, "# Number of entries: ") {
			count, _ = strconv.Atoi(s[21:])
		}
		if strings.HasPrefix(s, "*.") {
			names = append(names, s[2:])
		}
	}
	if count < 100000 || count != len(names) || time.Since(d) > 8*time.Hour || time.Since(d) < 0 {
		return errFeed
	}
	sort.Strings(names)
	feed.Lock()
	defer feed.Unlock()
	if d.Before(feed.date) {
		return errFeed
	}
	feed.names = names
	feed.date = d
	return nil
}
func refresh() error {
	c := http.Client{Timeout: 45 * time.Second, Transport: &http.Transport{}, CheckRedirect: func(*http.Request, []*http.Request) error { return errUnsafe }}
	r, e := c.Get("https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium.txt")
	if e != nil {
		return errors.New("Threat list server unavailable")
	}
	defer r.Body.Close()
	b, e := io.ReadAll(io.LimitReader(r.Body, 24<<20))
	if e != nil || r.StatusCode != 200 || parse(b) != nil {
		return errFeed
	}
	return protect(filepath.Join(home, "rules"), b)
}
func reputation(host string) error {
	feed.RLock()
	defer feed.RUnlock()
	if time.Since(feed.date) > 8*time.Hour || time.Since(feed.date) < 0 {
		return errFeed
	}
	for strings.Contains(host, ".") {
		i := sort.SearchStrings(feed.names, host)
		if i < len(feed.names) && feed.names[i] == host {
			return errors.New("Dangerous link detected. Download blocked.")
		}
		_, host, _ = strings.Cut(host, ".")
	}
	return nil
}

var valid = regexp.MustCompile("^[a-z0-9-]+([.][a-z0-9-]+)+$")

func check(raw string) (*url.URL, error) {
	u, e := url.Parse(raw)
	if e != nil || len(raw) > 4096 || u.Scheme != "https" || u.User != nil || u.Host != u.Hostname() {
		return nil, errUnsafe
	}
	h := strings.ToLower(u.Hostname())
	if !valid.MatchString(h) || strings.Contains(h, "xn--") || net.ParseIP(h) != nil || strings.HasSuffix(h, ".local") || strings.HasSuffix(h, ".localhost") {
		return nil, errUnsafe
	}
	u.Host = h
	u.Fragment = ""
	return u, nil
}
func public(a netip.Addr) bool {
	a = a.Unmap()
	if !a.IsGlobalUnicast() || a.IsPrivate() || a.IsLoopback() {
		return false
	}
	for _, r := range []string{"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "2001::/23", "2001:db8::/32", "2002::/16", "3fff::/20"} {
		if netip.MustParsePrefix(r).Contains(a) {
			return false
		}
	}
	return a.Is4() || netip.MustParsePrefix("2000::/3").Contains(a)
}
func fetch(ctx context.Context, raw string) (*http.Response, error) {
	for i := 0; i < 6; i++ {
		u, e := check(raw)
		if e != nil {
			return nil, e
		}
		h := u.Hostname()
		if e = reputation(h); e != nil {
			return nil, e
		}
		ips, e := net.DefaultResolver.LookupNetIP(ctx, "ip", h)
		if e != nil || len(ips) == 0 {
			return nil, errors.New("Host unavailable")
		}
		for _, ip := range ips {
			if !public(ip) {
				return nil, errUnsafe
			}
		}
		tr := &http.Transport{DisableKeepAlives: true, DisableCompression: true, ResponseHeaderTimeout: 15 * time.Second, TLSHandshakeTimeout: 12 * time.Second, MaxResponseHeaderBytes: 65536, DialContext: func(c context.Context, _, _ string) (net.Conn, error) {
			for _, ip := range ips {
				conn, x := (&net.Dialer{Timeout: 6 * time.Second}).DialContext(c, "tcp", net.JoinHostPort(ip.String(), "443"))
				if x == nil {
					return conn, nil
				}
			}
			return nil, errUnsafe
		}}
		req, e := http.NewRequestWithContext(ctx, "GET", u.String(), nil)
		if e != nil {
			return nil, errUnsafe
		}
		r, e := tr.RoundTrip(req)
		if e != nil {
			return nil, errors.New("Secure connection failed")
		}
		if r.StatusCode == 200 && r.Header.Get("Content-Encoding") == "" {
			return r, nil
		}
		r.Body.Close()
		next, e := r.Location()
		if e != nil || r.StatusCode < 300 || r.StatusCode >= 400 {
			return nil, errors.New("No public file available. Use an authorized direct link.")
		}
		raw = next.String()
	}
	return nil, errUnsafe
}

type Choice struct {
	URL, Name, Kind, Ext, Quality string
	Size                          int64
}

var kinds = map[string]string{"jpg": "Images", "jpeg": "Images", "png": "Images", "gif": "Images", "webp": "Images", "mp4": "Videos", "webm": "Videos", "mov": "Videos", "wav": "Music", "mp3": "Music", "ogg": "Music", "flac": "Music", "m4a": "Music", "pdf": "Documents"}
var clean = regexp.MustCompile("[^A-Za-z0-9 _-]+")

func identify(u *url.URL, b []byte, m string, n int64) (Choice, error) {
	name := path.Base(u.Path)
	ext := strings.ToLower(strings.TrimPrefix(path.Ext(name), "."))
	typ := strings.Split(m, ";")[0]
	found := map[string]string{"image/jpeg": "jpg", "image/png": "png", "image/gif": "gif", "image/webp": "webp", "audio/wave": "wav", "audio/mpeg": "mp3", "video/webm": "webm", "video/mp4": "mp4", "application/pdf": "pdf", "application/ogg": "ogg"}[http.DetectContentType(b)]
	if bytes.HasPrefix(b, []byte("fLaC")) {
		found = "flac"
	}
	if len(b) > 12 && string(b[4:8]) == "ftyp" {
		switch string(b[8:12]) {
		case "M4A ":
			found = "m4a"
		case "qt  ":
			found = "mov"
		}
	}
	if ext == "jpeg" {
		ext = "jpg"
	}
	if ext == "" {
		ext = found
	}
	allow := map[string]string{"jpg": "image/jpeg", "png": "image/png", "webp": "image/webp", "gif": "image/gif", "pdf": "application/pdf", "mp4": "video/mp4", "webm": "video/webm", "mp3": "audio/mpeg", "wav": "audio/wav audio/x-wav audio/wave", "ogg": "audio/ogg application/ogg", "m4a": "audio/mp4 audio/x-m4a", "mov": "video/quicktime", "flac": "audio/flac audio/x-flac"}
	if found == "" || ext != found || !(typ == "application/octet-stream" || strings.Contains(" "+allow[ext]+" ", " "+typ+" ")) {
		return Choice{}, errors.New("Unsupported or mismatched file type. Blocked.")
	}
	base := clean.ReplaceAllString(strings.TrimSuffix(name, path.Ext(name)), "_")
	if len(base) > 65 {
		base = base[:65]
	}
	return Choice{u.String(), "U_" + base + "." + ext, kinds[ext], ext, "Original", n}, nil
}
func inspect(raw string) ([]Choice, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 35*time.Second)
	defer cancel()
	r, e := fetch(ctx, raw)
	if e != nil {
		return nil, e
	}
	defer r.Body.Close()
	b, e := io.ReadAll(io.LimitReader(r.Body, 512))
	if e != nil {
		return nil, errUnsafe
	}
	m := r.Header.Get("Content-Type")
	u := r.Request.URL
	if !strings.HasPrefix(m, "text/html") {
		v, e := identify(u, b, m, r.ContentLength)
		return []Choice{v}, e
	}
	z := html.NewTokenizer(io.MultiReader(bytes.NewReader(b), io.LimitReader(r.Body, 2<<20)))
	seen := map[string]bool{}
	var out []Choice
	for len(out) < 30 {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		if tt != html.StartTagToken && tt != html.SelfClosingTagToken {
			continue
		}
		tok := z.Token()
		a := map[string]string{}
		for _, kv := range tok.Attr {
			a[kv.Key] = kv.Val
		}
		s := a["src"]
		switch tok.Data {
		case "video", "audio", "source", "img":
		case "a":
			s = a["href"]
		default:
			continue
		}
		link, e := u.Parse(s)
		if e != nil || s == "" || seen[link.String()] {
			continue
		}
		seen[link.String()] = true
		ext := strings.ToLower(strings.TrimPrefix(path.Ext(link.Path), "."))
		if _, e = check(link.String()); e != nil || kinds[ext] == "" || reputation(strings.ToLower(link.Hostname())) != nil {
			continue
		}
		q := "Page link"
		if a["height"] != "" {
			q = a["height"] + "p (page label)"
		}
		out = append(out, Choice{link.String(), path.Base(link.Path), kinds[ext], ext, q, -1})
	}
	if len(out) == 0 {
		return nil, errors.New("No supported public file on this page. Try the original media URL.")
	}
	return out, nil
}
