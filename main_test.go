package main

import (
	"fmt"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"
)

func TestAddresses(t *testing.T) {
	for _, s := range []string{"http://example.com", "https://a:b@example.org", "https://foo.local", "https://127.0.0.1", "file:///tmp/a", "https://foo.com:3000", "https://xn--bad.org"} {
		if _, e := check(s); e == nil {
			t.Error(s)
		}
	}
	for _, s := range []string{"127.0.0.1", "169.254.169.254", "192.168.0.1", "10.0.0.2", "::1", "::ffff:127.0.0.1", "fd00::1", "100.64.0.1", "2001:db8::1"} {
		if public(netip.MustParseAddr(s)) {
			t.Error(s)
		}
	}
	if !public(netip.MustParseAddr("8.8.8.8")) {
		t.Fail()
	}
}
func TestLimits(t *testing.T) {
	if guard(1<<30, 10, 1) || !guard(2<<30, 100, 1) || waitFor(1024, 1) != time.Second || waitFor(10, 0) != 0 {
		t.Fail()
	}
}
func TestFile(t *testing.T) {
	u, _ := url.Parse("https://example.org/a.jpg")
	if _, e := identify(u, []byte("MZ"), "image/jpeg", 10); e == nil {
		t.Fail()
	}
	if _, e := identify(u, []byte{255, 216, 255, 1}, "image/jpeg", 4); e != nil {
		t.Fatal(e)
	}
}
func TestSession(t *testing.T) {
	r := httptest.NewRequest("POST", "http://localhost/api", strings.NewReader("{}"))
	w := httptest.NewRecorder()
	api(w, r)
	if w.Code != 403 {
		t.Fail()
	}
}
func TestFeed(t *testing.T) {
	if reputation("site.example") == nil {
		t.Fail()
	}
	b := fmt.Sprintf("# Last modified: %s\n# Number of entries: 100000\n", time.Now().UTC().Format("02 Jan 2006 15:04 MST")) + strings.Repeat("*.bad.example\n", 100000)
	if parse([]byte(b)) != nil || reputation("sub.bad.example") == nil || reputation("good.example") != nil {
		t.Fail()
	}
	if raw, e := os.ReadFile("../rules"); e == nil {
		a := strings.Split(string(raw), "\n")
		a[7] = strings.Split(b, "\n")[0]
		if parse([]byte(strings.Join(a, "\n"))) != nil {
			t.Error("unexpected format")
		}
	}
}
