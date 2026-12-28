package scanner

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

// fakeDNS answers from a list. Names in fails time out, and everything else is not found.
type fakeDNS struct {
	hosts map[string]string
	txt   map[string][]string
	mail  bool
	fails string
}

func notFound(name string) error { return &net.DNSError{Name: name, IsNotFound: true} }

func (d fakeDNS) LookupHost(_ context.Context, name string) ([]string, error) {
	if ip := d.hosts[name]; ip != "" {
		return []string{ip}, nil
	}
	return nil, notFound(name)
}

func (d fakeDNS) LookupTXT(_ context.Context, name string) ([]string, error) {
	if name == d.fails {
		return nil, &net.DNSError{Name: name, IsTimeout: true}
	}
	if records := d.txt[name]; records != nil {
		return records, nil
	}
	return nil, notFound(name)
}

func (d fakeDNS) LookupMX(_ context.Context, name string) ([]*net.MX, error) {
	if d.mail {
		return []*net.MX{{Host: "mail." + name}}, nil
	}
	return nil, notFound(name)
}

func titles(findings []store.ScanFinding) []string {
	out := []string{}
	for _, f := range findings {
		out = append(out, f.Title)
	}
	return out
}

func wants(t *testing.T, findings []store.ScanFinding, want ...string) {
	t.Helper()
	got := titles(findings)
	for _, w := range want {
		if !slices.ContainsFunc(got, func(g string) bool { return strings.Contains(g, w) }) {
			t.Errorf("missing %q in %q", w, got)
		}
	}
}

func without(t *testing.T, findings []store.ScanFinding, not ...string) {
	t.Helper()
	for _, title := range titles(findings) {
		for _, n := range not {
			if strings.Contains(title, n) {
				t.Errorf("%q should not have been found", title)
			}
		}
	}
}

func portOf(t *testing.T, address string) int {
	t.Helper()
	u, err := url.Parse(address)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(u.Port())
	return port
}

func TestEmailRecords(t *testing.T) {
	const good, reject = "v=spf1 include:spf.protection.outlook.com -all", "v=DMARC1; p=reject; rua=mailto:d@example.gov.au"
	for name, tc := range map[string]struct {
		spf, dmarc []string
		want       string
	}{
		"all in order":              {[]string{good}, []string{reject}, ""},
		"soft fail is common":       {[]string{"v=spf1 mx ~all"}, []string{reject}, ""},
		"another record decides":    {[]string{"v=spf1 redirect=_spf.example.com"}, []string{reject}, ""},
		"unrelated records":         {[]string{"MS=ms123", good}, []string{reject}, ""},
		"none at all":               {nil, nil, "There is no SPF record|There is no DMARC policy"},
		"two SPF records":           {[]string{good, "v=spf1 -all"}, []string{reject}, "There is more than one SPF record"},
		"anyone may send":           {[]string{"v=spf1 +all"}, []string{reject}, "SPF lets any server send email as this domain"},
		"anyone may send, short":    {[]string{"v=spf1 all"}, []string{reject}, "SPF lets any server send email as this domain"},
		"no ending":                 {[]string{"v=spf1 mx"}, []string{reject}, "SPF does not say what to do with other senders"},
		"DMARC only reports":        {[]string{good}, []string{"v=DMARC1; p=none"}, "DMARC does not stop fake email"},
		"DMARC skips sub-domains":   {[]string{good}, []string{"v=DMARC1; p=reject; sp=none"}, "DMARC does not cover sub-domains"},
		"DMARC covers half of it":   {[]string{good}, []string{"v=DMARC1; p=reject; pct=50"}, "DMARC only covers some email"},
		"DMARC without a policy":    {[]string{good}, []string{"v=DMARC1; rua=mailto:x@example.org"}, "DMARC does not stop fake email"},
		"multiple DMARC policies":   {[]string{good}, []string{reject, "v=DMARC1; p=quarantine"}, "There is more than one DMARC policy"},
		"SPF 10 lookups passes":     {[]string{"v=spf1 include:a.example include:b.example include:c.example include:d.example include:e.example include:f.example include:g.example a mx exists:%{i}.example ip4:192.0.2.0/24 ip6:2001:db8::/32 -all"}, []string{reject}, ""},
		"SPF 11 lookups fails":      {[]string{"v=spf1 include:a.example include:b.example include:c.example include:d.example include:e.example include:f.example include:g.example include:h.example a mx ptr -all"}, []string{reject}, "SPF exceeds the 10 DNS lookup limit"},
		"spaces around the version": {[]string{good}, []string{"v=DMARC1 ; p=quarantine"}, ""},
	} {
		dns := fakeDNS{txt: map[string][]string{"agency.gov.au": tc.spf, "_dmarc.agency.gov.au": tc.dmarc}}
		found, err := auditEmail(context.Background(), "agency.gov.au", dns)
		if got := strings.Join(titles(found), "|"); err != nil || got != tc.want {
			t.Errorf("%s: got %q (%v), want %q", name, got, err, tc.want)
		}
	}

	// A lookup that times out is not a missing record.
	if found, err := auditEmail(context.Background(), "agency.gov.au", fakeDNS{fails: "_dmarc.agency.gov.au"}); err == nil || found != nil {
		t.Fatalf("no answer should mean no result, got %q (%v)", titles(found), err)
	}
	// Encryption between mail servers only matters to a domain that receives email.
	found, err := auditEmail(context.Background(), "agency.gov.au", fakeDNS{mail: true})
	if err != nil {
		t.Fatal(err)
	}
	wants(t, found, "Email to the domain can be sent without encryption", "Mail servers have nowhere to report encryption failures")

	// When both MTA-STS and TLS-RPT are published, neither finding is raised.
	found, err = auditEmail(context.Background(), "agency.gov.au", fakeDNS{
		mail: true,
		txt: map[string][]string{
			"agency.gov.au":            {good},
			"_dmarc.agency.gov.au":     {reject},
			"_mta-sts.agency.gov.au":   {"v=STSv1; id=20261228"},
			"_smtp._tls.agency.gov.au": {"v=TLSRPTv1; rua=mailto:tls@agency.gov.au"},
		},
	})
	if err != nil || len(found) != 0 {
		t.Fatalf("expected no findings with MTA-STS and TLS-RPT, got %q (%v)", titles(found), err)
	}

	// A timeout reading TLS-RPT fails closed instead of reporting a missing record.
	if found, err := auditEmail(context.Background(), "agency.gov.au", fakeDNS{mail: true, fails: "_smtp._tls.agency.gov.au"}); err == nil || found != nil {
		t.Fatalf("TLS-RPT lookup timeout should fail closed, got %q (%v)", titles(found), err)
	}
}

func TestMailDomain(t *testing.T) {
	for host, want := range map[string]string{
		"portal.agency.gov.au": "agency.gov.au",
		"agency.gov.au":        "agency.gov.au",
		"www.example.com":      "example.com",
		"files.corp.internal":  "",
		"localhost":            "",
		"192.0.2.1":            "",
	} {
		if got := mailDomain(host); got != want {
			t.Errorf("%s: got %q, want %q", host, got, want)
		}
	}
}

func TestExternalScanRefusesWhatItCannotFind(t *testing.T) {
	for target, want := range map[string]string{
		"gone.example.org":  "no address",
		"":                  "not a host",
		"a b.example.org":   "not a host",
		"cloud.example.org": "not an address Numbat will scan",
		"169.254.169.254":   "not an address Numbat will scan",
	} {
		run, err := RunExternalScan(context.Background(), ExternalOptions{Target: target, Resolver: fakeDNS{hosts: map[string]string{"cloud.example.org": "169.254.169.254"}}})
		if err == nil || run != nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: want an error with %q, got %v", target, want, err)
		}
	}
}

func TestExternalScan(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Server", "Microsoft-IIS/10.0")
		w.Header().Set("Content-Security-Policy", "default-src 'self'; frame-ancestors 'none'")
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS10, CipherSuites: anyTLS("").CipherSuites}
	srv.StartTLS()
	defer srv.Close()
	port := portOf(t, srv.URL)

	run, err := RunExternalScan(context.Background(), ExternalOptions{
		Target: "https://Portal.Agency.gov.au/", Ports: []int{port, 1}, HTTPSPort: port, Timeout: 2 * time.Second,
		Resolver: fakeDNS{hosts: map[string]string{"portal.agency.gov.au": "127.0.0.1"}, fails: "agency.gov.au"},
	})
	if err != nil {
		t.Fatal(err)
	}
	wants(t, run.Findings, "It still accepts old encryption", "It accepts weak ciphers", "Its certificate is self-signed", "Its certificate is for a different name",
		"Browsers are not told to always use encryption", "It says which software version it runs")
	without(t, run.Findings, "Nothing limits which scripts", "inside a frame", "SPF", "DMARC", "expire", "Port ")
	if run.Target != "portal.agency.gov.au" || !slices.Equal(run.Summary["ports_open"].([]int), []int{port}) {
		t.Errorf("target %q, open ports %v", run.Target, run.Summary["ports_open"])
	}
	if missed := run.Summary["not_checked"].([]string); !slices.Equal(missed, []string{"dns_email"}) {
		t.Errorf("the email lookup failed, so say it was not checked; got %v", missed)
	}
	if names := run.Summary["certificate_names"].([]string); !slices.Contains(names, "example.com") {
		t.Errorf("the other names on the certificate are worth knowing, got %v", names)
	}
}

func TestScanCutShortIsNotKept(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for name, scan := range map[string]func() (*store.ScanRun, error){
		"external": func() (*store.ScanRun, error) {
			return RunExternalScan(ctx, ExternalOptions{Target: "127.0.0.1", Ports: []int{1}})
		},
		"network": func() (*store.ScanRun, error) {
			return RunLANScan(ctx, LANOptions{TargetCIDR: "127.0.0.1", Ports: []int{1}})
		},
		"website": func() (*store.ScanRun, error) { return RunWebScan(ctx, WebOptions{TargetURL: "http://127.0.0.1:1"}) },
	} {
		if run, err := scan(); err == nil || run != nil {
			t.Errorf("%s: an unfinished scan would make everything it missed look fine", name)
		}
	}
}

func webScan(t *testing.T, srv *httptest.Server) []store.ScanFinding {
	t.Helper()
	run, err := RunWebScan(context.Background(), WebOptions{TargetURL: srv.URL})
	if err != nil {
		t.Fatal(err)
	}
	return run.Findings
}

func TestWebScanFindsRealProblems(t *testing.T) {
	files := map[string]string{
		"/.env": "DB_HOST=localhost\nAPP_ENV=prod\n", "/.git/HEAD": "ref: refs/heads/main\n", "/.git/config": "[core]\n\trepositoryformatversion = 0\n[remote \"origin\"]\n\turl = https://example.org/repo.git\n",
		"/.htpasswd": "admin:$apr1$xyz$abcdefghijk\n", "/docker-compose.yml": "services:\n  web:\n    image: nginx:latest\n    ports:\n      - \"80:80\"\n",
		"/swagger.json": `{"openapi":"3.0.0"}`,
		"/debug/pprof/": "<html><title>/debug/pprof/</title><a href='goroutine?debug=1'>goroutine</a>", "/backup.sql": "-- dump\nCREATE TABLE users (id int);\n",
		"/web.config": `<?xml version="1.0"?><configuration><connectionStrings/></configuration>`, "/appsettings.json": `{"ConnectionStrings":{"Default":"Server=sql"}}`,
		"/metrics": "# HELP go_goroutines Number\n", "/graphql": `{"data":{"__schema":{"queryType":{"name":"Query"}}}}`,
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodTrace {
			_ = r.Write(w)
			return
		}
		if body, ok := files[r.URL.Path]; ok {
			_, _ = w.Write([]byte(body))
			return
		}
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Access-Control-Allow-Origin", r.Header.Get("Origin"))
		w.Header().Set("Access-Control-Allow-Credentials", "true")
		w.Header().Add("Set-Cookie", "session=abc; Path=/")
		w.Header().Add("Set-Cookie", "theme=dark; Path=/")
	}))
	defer srv.Close()
	found := webScan(t, srv)
	wants(t, found, ".env file", "source code history", "Git configuration", ".htpasswd password file", "docker-compose.yml", "API description", "debugging pages", "copy of its database", "web.config", "appsettings.json", "metrics", "GraphQL",
		"TRACE", "Any website can act as a signed-in visitor", `cookie "session"`, "works without encryption", "where to report a security problem")
	without(t, found, "theme", "status page", "PHP")
}

func TestFramingProtectionChecks(t *testing.T) {
	u, _ := url.Parse("https://portal.agency.gov.au/")
	for name, tc := range map[string]struct {
		xfo, csp string
		wantBad  bool
	}{
		"frame-ancestors wildcard overrides DENY": {"DENY", "default-src 'self'; frame-ancestors *", true},
		"frame-ancestors self passes":             {"", "default-src 'self'; frame-ancestors 'self'", false},
		"frame-ancestors empty fails":             {"DENY", "frame-ancestors", true},
		"invalid XFO ALLOWALL fails":              {"ALLOWALL", "default-src 'self'", true},
		"XFO SAMEORIGIN passes":                   {"SAMEORIGIN", "default-src 'self'", false},
		"XFO DENY passes":                         {"DENY", "default-src 'self'", false},
	} {
		h := http.Header{}
		if tc.xfo != "" {
			h.Set("X-Frame-Options", tc.xfo)
		}
		if tc.csp != "" {
			h.Set("Content-Security-Policy", tc.csp)
		}
		got := checkHeaders(about{host: "portal.agency.gov.au", port: 443, protocol: "https", category: "header"}, &page{header: h, url: u})
		has := slices.ContainsFunc(titles(got), func(s string) bool { return strings.Contains(s, "inside a frame") })
		if has != tc.wantBad {
			t.Errorf("%s: got framing finding=%v, want %v (%q)", name, has, tc.wantBad, titles(got))
		}
	}
}

func TestWebScanNullOriginCORS(t *testing.T) {
	withCreds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.Header.Get("Origin") == "null" {
			w.Header().Set("Access-Control-Allow-Origin", "null")
			w.Header().Set("Access-Control-Allow-Credentials", "true")
		}
	}))
	defer withCreds.Close()
	wants(t, webScan(t, withCreds), "Sandboxed pages can act as a signed-in visitor (CORS)")

	noCreds := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/" && r.Header.Get("Origin") == "null" {
			w.Header().Set("Access-Control-Allow-Origin", "null")
		}
	}))
	defer noCreds.Close()
	without(t, webScan(t, noCreds), "Sandboxed pages can act as a signed-in visitor (CORS)")
}

// Single-page apps answer every address with the same page. None of that is a leak.
func TestWebScanIsNotFooledByOnePageApps(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`<!doctype html><html><meta charset="utf-8"><script>API_URL = "/api"; // phpinfo PHP Version Configuration, # HELP swagger openapi
# HELP metrics
</script>/debug/pprof/ goroutine Apache Server Status <configuration create table ref: refs/
[core]
services:
  web:
    image: nginx
admin:$apr1$xyz$abcdefghijk
</html>`))
	}))
	defer srv.Close()
	for _, f := range webScan(t, srv) {
		if strings.Contains(f.Title, "public") {
			t.Errorf("%q was reported for an ordinary page", f.Title)
		}
	}
}

func TestWebScanStaysOnTheTarget(t *testing.T) {
	other := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { t.Error("another website was scanned") }))
	defer other.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, strings.Replace(other.URL, "127.0.0.1", "localhost", 1), http.StatusFound)
	}))
	defer srv.Close()
	webScan(t, srv)
}

func TestWebScanRefusesOtherAddresses(t *testing.T) {
	for _, address := range []string{"", "ftp://example.org", "https://user:pass@example.org", "https://169.254.169.254/latest/meta-data", "file:///etc/passwd"} {
		if run, err := RunWebScan(context.Background(), WebOptions{TargetURL: address}); err == nil || run != nil {
			t.Errorf("%q should be refused", address)
		}
	}
}

func TestLANScan(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_, _ = c.Write([]byte("SSH-2.0-OpenSSH_9.6p1\x00\r\n"))
			_ = c.Close()
		}
	}()
	port := ln.Addr().(*net.TCPAddr).Port
	run, err := RunLANScan(context.Background(), LANOptions{TargetCIDR: "127.0.0.1", Ports: []int{port}})
	if err != nil {
		t.Fatal(err)
	}
	if run.Target != "127.0.0.1/32" || len(run.Findings) != 1 || !strings.HasSuffix(run.Findings[0].Evidence, "said: SSH-2.0-OpenSSH_9.6p1") {
		t.Fatalf("got %q with %+v", run.Target, run.Findings)
	}

	for network, want := range map[string]string{
		"10.0.0.0/16": "too big", "not-a-network": "write it like", "fe80::/120": "only IPv4", "169.254.0.0/24": "will not scan|not a network Numbat",
	} {
		_, err := RunLANScan(context.Background(), LANOptions{TargetCIDR: network})
		if err == nil || !slices.ContainsFunc(strings.Split(want, "|"), func(w string) bool { return strings.Contains(err.Error(), w) }) {
			t.Errorf("%s: want %q, got %v", network, want, err)
		}
	}
	hosts, network, err := expandTargetHosts("192.168.1.77/24")
	if err != nil || network != "192.168.1.0/24" || len(hosts) != 254 || hosts[0] != "192.168.1.1" || hosts[253] != "192.168.1.254" {
		t.Fatalf("got %d hosts in %s (%v)", len(hosts), network, err)
	}
	if hosts, _, err := expandTargetHosts("192.168.1.128/28"); err != nil || len(hosts) != 16 || hosts[0] != "192.168.1.128" {
		t.Fatalf("a part of a network has no addresses to leave out: %v %v", hosts, err)
	}
}

func TestMachinesPutsUnknownOnesFirst(t *testing.T) {
	run := &store.ScanRun{Findings: []store.ScanFinding{{Host: "10.0.0.9"}, {Host: "10.0.0.21"}, {Host: "10.0.0.201"}, {Host: "10.0.0.9"}}}
	got := Machines(run, []store.Device{{ID: "d", Hostname: "FIN-01", IPAddress: "10.0.0.9"}})
	if len(got) != 3 || got[0].Host != "10.0.0.21" || got[1].Host != "10.0.0.201" || !got[2].Enrolled || got[2].Hostname != "FIN-01" {
		t.Fatalf("got %+v", got)
	}
}

func TestTwoSitesWithTheSameAddresses(t *testing.T) {
	run := &store.ScanRun{Findings: []store.ScanFinding{{Host: "192.168.1.9"}}}
	got := Machines(run, []store.Device{{ID: "s", Hostname: "SYD-01", IPAddress: "192.168.1.9"}, {ID: "p", Hostname: "PER-01", IPAddress: "192.168.1.9"}})
	if len(got) != 1 || !got[0].Enrolled || got[0].DeviceID != "" || got[0].Hostname != "PER-01 or SYD-01" {
		t.Fatalf("got %+v", got)
	}
}

func TestSaveKeepsWhatCouldNotBeChecked(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	scan := func(at time.Time, missed []string, findings ...store.ScanFinding) *ScanDiff {
		t.Helper()
		run := finish("external", "portal.agency.gov.au", "", at, map[string]any{notChecked: missed}, findings)
		run.CompletedAt = at
		diff, err := Save(ctx, st, run)
		if err != nil {
			t.Fatal(err)
		}
		return diff
	}
	dmarc := store.ScanFinding{Severity: "high", Category: "dns_email", Title: "There is no DMARC policy"}
	rdp := store.ScanFinding{Severity: "high", Category: "port", Title: "RDP is open", Port: 3389}
	first := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	if diff := scan(first, nil, dmarc, rdp); diff != nil {
		t.Fatalf("there is nothing to compare the first scan with: %+v", diff)
	}

	// DNS does not answer the second time. The port really has been closed.
	for i := 1; i <= 2; i++ {
		diff := scan(first.AddDate(0, 0, i), []string{"dns_email"})
		if len(diff.NewFindings) != 0 || (i == 1) != (len(diff.ResolvedFindings) == 1) {
			t.Fatalf("scan %d: only the port was fixed, got %+v", i+1, diff)
		}
		latest, _ := st.LatestScanRuns(ctx)
		if len(latest[0].Findings) != 1 || latest[0].Findings[0].Title != dmarc.Title || latest[0].Findings[0].Metadata["last_seen"] != first.Format(time.RFC3339) {
			t.Fatalf("the DMARC problem should stay, with the day it was really seen: %+v", latest[0].Findings)
		}
	}

	if diff := scan(first.AddDate(0, 0, 3), nil); len(diff.ResolvedFindings) != 1 {
		t.Fatalf("once it is checked and gone, it is fixed: %+v", diff)
	}
}

func makeTestCert(t *testing.T, commonName string, signer any, key any, parent *x509.Certificate, alg x509.SignatureAlgorithm, isCA bool) *x509.Certificate {
	t.Helper()
	now := time.Now().UTC()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: commonName},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(180 * day),
		DNSNames:              []string{commonName},
		SignatureAlgorithm:    alg,
		BasicConstraintsValid: true,
		IsCA:                  isCA,
	}
	var pub any
	switch k := key.(type) {
	case *rsa.PrivateKey:
		pub = &k.PublicKey
	case *ecdsa.PrivateKey:
		pub = &k.PublicKey
	default:
		t.Fatalf("unsupported key type %T", key)
	}
	if parent == nil {
		parent = tmpl
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, pub, signer)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestCheckCertificateKeyAndSignature(t *testing.T) {
	now := time.Now().UTC()
	it := about{host: "portal.agency.gov.au", port: 443, protocol: "tcp", category: "tls"}

	// Trusted P-256 SHA-256 root and leaf should pass key and signature checks.
	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	root := makeTestCert(t, "Test Root CA", rootKey, rootKey, nil, x509.ECDSAWithSHA256, true)
	roots := x509.NewCertPool()
	roots.AddCert(root)

	goodKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	goodLeaf := makeTestCert(t, "portal.agency.gov.au", rootKey, goodKey, root, x509.ECDSAWithSHA256, false)
	if got := checkCertificate(it, []*x509.Certificate{goodLeaf, root}, "portal.agency.gov.au", roots, now); len(got) != 0 {
		t.Fatalf("expected P-256 SHA-256 cert to pass, got %q", titles(got))
	}

	// Self-signed SHA-1 root should be ignored when leaf itself uses SHA-256.
	sha1RootKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sha1Root := makeTestCert(t, "Legacy Root CA", sha1RootKey, sha1RootKey, nil, x509.SHA1WithRSA, true)
	sha1Roots := x509.NewCertPool()
	sha1Roots.AddCert(sha1Root)
	leafUnderSHA1Root := makeTestCert(t, "portal.agency.gov.au", sha1RootKey, goodKey, sha1Root, x509.SHA256WithRSA, false)
	without(t, checkCertificate(it, []*x509.Certificate{leafUnderSHA1Root, sha1Root}, "portal.agency.gov.au", sha1Roots, now), "weak signature algorithm")

	// SHA-1 leaf should fail.
	sha1LeafKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	sha1Leaf := makeTestCert(t, "portal.agency.gov.au", sha1RootKey, sha1LeafKey, sha1Root, x509.SHA1WithRSA, false)
	wants(t, checkCertificate(it, []*x509.Certificate{sha1Leaf, sha1Root}, "portal.agency.gov.au", sha1Roots, now), "Its certificate uses a weak signature algorithm")

	// P-224 ECDSA leaf should fail key length check.
	p224Key, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p224Leaf := makeTestCert(t, "portal.agency.gov.au", rootKey, p224Key, root, x509.ECDSAWithSHA256, false)
	wants(t, checkCertificate(it, []*x509.Certificate{p224Leaf, root}, "portal.agency.gov.au", roots, now), "Its certificate uses a key that is too short")

	// Weak non-self-signed intermediate should also fail.
	weakInter := makeTestCert(t, "Legacy Intermediate CA", sha1RootKey, sha1LeafKey, sha1Root, x509.SHA1WithRSA, true)
	leafUnderWeakInter := makeTestCert(t, "portal.agency.gov.au", sha1LeafKey, goodKey, weakInter, x509.SHA256WithRSA, false)
	wants(t, checkCertificate(it, []*x509.Certificate{leafUnderWeakInter, weakInter, sha1Root}, "portal.agency.gov.au", sha1Roots, now), "Its certificate uses a weak signature algorithm")
}

func TestLANMetadataMergesBannerAndNoPassword(t *testing.T) {
	both := lanFindingMetadata("RFB 003.008", unprotected[5900].name, 5900)
	if both["banner"] != "RFB 003.008" || both[noPasswordKey] != true {
		t.Fatalf("expected both banner and %s preserved, got %+v", noPasswordKey, both)
	}
	bannerOnly := lanFindingMetadata("SSH-2.0-OpenSSH_9.6", "It offers SSH", 22)
	if bannerOnly["banner"] != "SSH-2.0-OpenSSH_9.6" || bannerOnly[noPasswordKey] != nil {
		t.Fatalf("expected banner only, got %+v", bannerOnly)
	}
	openOnly := lanFindingMetadata("", unprotected[6379].name, 6379)
	if openOnly[noPasswordKey] != true || openOnly["banner"] != nil {
		t.Fatalf("expected %s only, got %+v", noPasswordKey, openOnly)
	}
	if empty := lanFindingMetadata("", "It offers HTTPS", 443); empty != nil {
		t.Fatalf("expected nil metadata when neither applies, got %+v", empty)
	}
}

func TestWinRMHTTPSPortParity(t *testing.T) {
	if !slices.Contains(externalPorts, 5986) {
		t.Fatal("externalPorts is missing port 5986")
	}
	ext, ok := exposedServices[5986]
	if !ok || ext.severity == "" || ext.fix == "" {
		t.Fatalf("exposedServices[5986] incomplete: %+v (ok=%v)", ext, ok)
	}
	if !slices.Contains(lanPorts, 5986) {
		t.Fatal("lanPorts is missing port 5986")
	}
	lan, ok := lanServices[5986]
	if !ok || lan.severity == "" || lan.fix == "" {
		t.Fatalf("lanServices[5986] incomplete: %+v (ok=%v)", lan, ok)
	}
}
