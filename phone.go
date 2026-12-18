package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"github.com/skip2/go-qrcode"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"
)

var phoneInfo struct{ QR, Code, Cert, Address string }
var phone *http.Server

type Pair struct {
	IP            string
	Key, Cert, CA []byte
}

func credentials(ip string) (Pair, error) {
	var a Pair
	path := filepath.Join(home, "pair")
	if json.Unmarshal(read(path), &a) == nil && a.IP == ip {
		if c, e := x509.ParseCertificate(a.Cert); e == nil && time.Now().Before(c.NotAfter) {
			return a, nil
		}
	}
	ca, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	root := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: "UDown local " + ip}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().AddDate(1, 0, 0), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	pub, e := x509.CreateCertificate(rand.Reader, root, root, &ca.PublicKey, ca)
	if e != nil {
		return a, e
	}
	c := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: ip}, NotBefore: root.NotBefore, NotAfter: root.NotAfter, IPAddresses: []net.IP{net.ParseIP(ip)}, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	cert, e := x509.CreateCertificate(rand.Reader, c, root, &leaf.PublicKey, ca)
	if e != nil {
		return a, e
	}
	key, _ := x509.MarshalECPrivateKey(leaf)
	a = Pair{ip, key, cert, pub}
	b, _ := json.Marshal(a)
	return a, protect(path, b)
}
func togglePhone() error {
	if phone != nil {
		phone.Close()
		os.Remove(filepath.Join(home, "inbox-code"))
		phone = nil
		phoneInfo.QR = ""
		phoneInfo.Code = ""
		return nil
	}
	addrs, _ := net.InterfaceAddrs()
	var ip string
	for _, a := range addrs {
		n, ok := a.(*net.IPNet)
		if ok && n.IP.To4() != nil && n.IP.IsPrivate() {
			ip = n.IP.String()
			break
		}
	}
	if ip == "" {
		return errors.New("Connect to private Wi-Fi first")
	}
	a, e := credentials(ip)
	if e != nil {
		return errUnsafe
	}
	addr := ip + ":47281"
	l, e := net.Listen("tcp4", addr)
	if e != nil {
		return errors.New("Port 47281 unavailable")
	}
	cert := filepath.Join(home, "UDown-local.cer")
	if os.WriteFile(cert, a.CA, 0600) != nil {
		l.Close()
		return errUnsafe
	}
	key, _ := x509.ParseECPrivateKey(a.Key)
	url := "https://" + addr
	qr, _ := qrcode.Encode(url, qrcode.Medium, 240)
	phoneInfo.QR = base64.StdEncoding.EncodeToString(qr)
	phoneInfo.Address = url
	phoneInfo.Cert = cert
	secret := filepath.Join(home, "inbox-code")
	code := string(read(secret))
	if len(code) != 12 {
		code = id()[:12]
		if protect(secret, []byte(code)) != nil {
			l.Close()
			return errUnsafe
		}
	}
	phoneInfo.Code = code
	var last time.Time
	phone = &http.Server{ReadTimeout: 8 * time.Second, WriteTimeout: 8 * time.Second, MaxHeaderBytes: 8192, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h, _, _ := net.SplitHostPort(r.RemoteAddr)
		if r.Host != addr || !net.ParseIP(h).IsPrivate() {
			http.Error(w, "Denied", 403)
			return
		}
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Cache-Control", "no-store")
		if r.Method == "GET" {
			if r.URL.Path == "/sw.js" {
				w.Header().Set("Content-Type", "application/javascript")
				io.WriteString(w, worker)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			io.WriteString(w, phoneUI)
			return
		}
		if r.Method != "POST" || r.Header.Get("Origin") != url || r.Header.Get("X-Pair") != code {
			http.Error(w, "Check the code", 403)
			return
		}
		b, _ := io.ReadAll(io.LimitReader(r.Body, 4097))
		s := string(b)
		if _, e := check(s); e != nil {
			http.Error(w, "Invalid HTTPS address", 400)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		if code != phoneInfo.Code || len(db.Inbox) >= 20 || time.Since(last) < time.Second {
			http.Error(w, "Try again later", 429)
			return
		}
		for _, v := range db.Inbox {
			if v == s {
				return
			}
		}
		db.Inbox = append(db.Inbox, s)
		if persist() != nil {
			db.Inbox = db.Inbox[:len(db.Inbox)-1]
			http.Error(w, "Storage failure", 500)
			return
		}
		last = time.Now()
	})}
	go phone.Serve(tls.NewListener(l, &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{{Certificate: [][]byte{a.Cert}, PrivateKey: key}}}))
	return nil
}

const phoneUI = `<!doctype html><meta name="viewport" content="width=device-width,initial-scale=1"><title>UDown Send</title><style>body{background:#102e31;color:white;font:17px system-ui;margin:12% 7%}input,button{box-sizing:border-box;width:100%;padding:16px;border:0;border-radius:13px;margin:8px 0;font-size:16px}button{background:#acffda}</style><h1>UDown</h1><p>Send a link for desktop approval.</p><input id="code" placeholder="Desktop code" autocomplete="off"><input id="link" type="url" placeholder="https://" autocomplete="off"><button onclick="send()">Send to laptop</button><p id="msg"></p><script>const $=id=>document.getElementById(id)
const pin=$('code'),field=$('link'),statusBox=$('msg')
async function key(){
 const material=await crypto.subtle.importKey('raw',new TextEncoder().encode(pin.value.trim()),'PBKDF2',false,['deriveKey'])
 return crypto.subtle.deriveKey({name:'PBKDF2',salt:new TextEncoder().encode(location.origin),iterations:250000,hash:'SHA-256'},material,{name:'AES-GCM',length:256},false,['encrypt','decrypt'])
}
async function send(){
 if(!/^[a-f0-9]{12}$/.test(pin.value.trim())){statusBox.textContent='Enter the current desktop code';return}
 try{
 const k=await key()
 if(localStorage.pending){
 let o=JSON.parse(localStorage.pending)
 let old=new TextDecoder().decode(await crypto.subtle.decrypt({name:'AES-GCM',iv:new Uint8Array(o.iv)},k,new Uint8Array(o.data)))
 if(field.value&&field.value!==old){statusBox.textContent='Finish or discard the pending link first';return}
 field.value=old
 }
 if(!field.value.startsWith('https://')){statusBox.textContent='Paste an HTTPS address';return}
 const iv=crypto.getRandomValues(new Uint8Array(12))
 const data=await crypto.subtle.encrypt({name:'AES-GCM',iv},k,new TextEncoder().encode(field.value.trim()))
 localStorage.pending=JSON.stringify({iv:Array.from(iv),data:Array.from(new Uint8Array(data)),time:Date.now()})
 }catch{statusBox.textContent='Could not unlock pending link. Use the original code or discard.';return}
 try{let r=await fetch('/',{method:'POST',headers:{'X-Pair':pin.value.trim()},body:field.value.trim()});statusBox.textContent=r.ok?'Waiting for desktop approval':await r.text();if(r.ok){field.value='';localStorage.removeItem('pending')}}catch{statusBox.textContent='Waiting for laptop. Reopen here with this code to retry.'}
}
if(localStorage.pending&&Date.now()-JSON.parse(localStorage.pending).time>172800000)localStorage.removeItem('pending')
if(localStorage.pending)statusBox.textContent='One pending link. Enter the original code to retry.'
if('serviceWorker' in navigator)navigator.serviceWorker.register('/sw.js').catch(()=>statusBox.textContent='Offline page unavailable')
addEventListener('online',()=>{if(localStorage.pending&&pin.value)send()})
</script><button onclick="localStorage.removeItem('pending');field.value='';statusBox.textContent='Pending link cleared'">Discard pending link</button>`
const worker = `self.addEventListener('install',e=>e.waitUntil(caches.open('udown1').then(c=>c.add('/'))));self.addEventListener('fetch',e=>{if(e.request.method==='GET'&&e.request.mode==='navigate')e.respondWith(fetch(e.request).catch(()=>caches.match('/')))})`
