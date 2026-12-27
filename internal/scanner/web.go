package scanner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jusso-dev/numbat/internal/store"
)

// page is what came back from one request.
type page struct {
	status  int
	header  http.Header
	cookies []*http.Cookie
	body    string
	url     *url.URL // where any redirects ended
}

func fetch(ctx context.Context, client *http.Client, method, address string, header map[string]string) (*page, error) {
	return send(ctx, client, method, address, header, "")
}

func send(ctx context.Context, client *http.Client, method, address string, header map[string]string, body string) (*page, error) {
	req, err := http.NewRequestWithContext(ctx, method, address, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Numbat-Scanner/1.0")
	for name, value := range header {
		req.Header.Set(name, value)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if err != nil {
		return nil, err
	}
	return &page{status: resp.StatusCode, header: resp.Header, cookies: resp.Cookies(), body: string(raw), url: resp.Request.URL}, nil
}

func (p *page) isHTML() bool {
	start := strings.ToLower(strings.TrimSpace(p.body[:min(len(p.body), 512)]))
	return strings.HasPrefix(start, "<!doctype") || strings.HasPrefix(start, "<html") || strings.HasPrefix(start, "<head")
}

var maxAge = regexp.MustCompile(`(?i)max-age\s*=\s*"?(\d+)`)

const halfYear = 182 * 24 * 60 * 60

// checkHeaders looks at the protections a site asks browsers to apply.
func checkHeaders(it about, p *page) []store.ScanFinding {
	var findings []store.ScanFinding
	address := p.url.Scheme + "://" + p.url.Host + p.url.Path
	missing := func(name string) string { return address + " does not send " + name }
	if p.url.Scheme == "https" {
		const fix = "Send this header on every page: Strict-Transport-Security: max-age=31536000; includeSubDomains"
		value := p.header.Get("Strict-Transport-Security")
		if value == "" {
			findings = append(findings, it.found("medium", "Browsers are not told to always use encryption", "Someone on the same network can redirect a visitor to an unencrypted copy of the site.", missing("Strict-Transport-Security"), fix))
		} else if m := maxAge.FindStringSubmatch(value); m == nil || atoi(m[1]) < halfYear {
			findings = append(findings, it.found("low", "Browsers forget too soon to always use encryption", "The rule only holds for as long as the header says, and visitors may not come back in that time.", "Strict-Transport-Security: "+value, fix))
		}
	}
	csp := p.header.Get("Content-Security-Policy")
	if csp == "" {
		findings = append(findings, it.found("medium", "Nothing limits which scripts can run", "If an attacker finds a way to add a script to a page, the browser runs it.", missing("Content-Security-Policy"), "Add a Content-Security-Policy header. Start with Content-Security-Policy-Report-Only to see what it would block."))
	}
	if !blocksFraming(p.header.Get("X-Frame-Options"), csp) {
		findings = append(findings, it.found("low", "Other websites can show this one inside a frame", "A fake page can place the real one under its own buttons, and trick people into clicking.", missing("X-Frame-Options, or a policy with frame-ancestors"), "Add frame-ancestors 'none' to the Content-Security-Policy, or name the sites that may do it."))
	}
	if !strings.EqualFold(strings.TrimSpace(p.header.Get("X-Content-Type-Options")), "nosniff") {
		findings = append(findings, it.found("low", "Browsers may guess what kind of file they were sent", "An uploaded file could be run as a script.", missing("X-Content-Type-Options: nosniff"), "Send this header on every page: X-Content-Type-Options: nosniff"))
	}
	for _, name := range []string{"Server", "X-Powered-By", "X-AspNet-Version"} {
		if value := p.header.Get(name); strings.ContainsAny(value, "0123456789") {
			findings = append(findings, it.found("low", "It says which software version it runs", "Attackers search for versions with known flaws.", name+": "+value, "Remove the "+name+" header, or take the version out of it."))
		}
	}
	return findings
}

func atoi(s string) int {
	n, err := strconv.Atoi(s)
	if err != nil {
		return 1 << 31 // more digits than fit is long enough
	}
	return n
}

// checkPlainHTTP asks for a page without encryption. A site should answer by sending people to the encrypted one.
func checkPlainHTTP(ctx context.Context, t target, it about, timeout time.Duration) []store.ScanFinding {
	client := t.client(timeout, &http.Transport{})
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	address := "http://" + t.host + "/"
	p, err := fetch(ctx, client, http.MethodGet, address, nil)
	if err != nil || p.status >= 400 || strings.HasPrefix(strings.ToLower(p.header.Get("Location")), "https://") {
		return nil
	}
	return []store.ScanFinding{it.found("medium", "The site works without encryption", "Anyone on the same network can read or change what a visitor sees.", fmt.Sprintf("%s answered with status %d and did not send people to https", address, p.status), "Send every http:// request to the same address on https://.")}
}

// WebOptions describes a scan of one website.
type WebOptions struct {
	TargetURL     string
	CollectorName string
	Resolver      Resolver
}

func siteURL(address string) (*url.URL, error) {
	address = strings.TrimSpace(address)
	if address == "" {
		return nil, errors.New("enter the address of a website")
	}
	if !strings.Contains(address, "://") {
		address = "https://" + address
	}
	u, err := url.Parse(address)
	if err != nil || !validHost(u.Hostname()) || (u.Scheme != "https" && u.Scheme != "http") || u.User != nil {
		return nil, fmt.Errorf("%q is not the address of a website", address)
	}
	u.Host, u.Fragment = strings.ToLower(u.Host), ""
	return u, nil
}

const elsewhere = "https://numbat-check.example"

var sessionCookie = regexp.MustCompile(`(?i)sess|sid$|^sid|auth|token|jwt|identity|login`)

// RunWebScan checks one website: the protections it asks browsers for, its cookies, and files that should never be
// public. It only asks for pages, and never submits a form or tries a password.
func RunWebScan(ctx context.Context, opts WebOptions) (*store.ScanRun, error) {
	started := time.Now().UTC()
	u, err := siteURL(opts.TargetURL)
	if err != nil {
		return nil, err
	}
	t, err := resolve(ctx, strings.ToLower(u.Hostname()), opts.Resolver)
	if err != nil {
		return nil, err
	}
	client := t.client(8*time.Second, looseTLS())
	home, err := fetch(ctx, client, http.MethodGet, u.String(), map[string]string{"Origin": elsewhere})
	if err != nil {
		return nil, fmt.Errorf("%s did not answer: %w", u.Redacted(), err)
	}

	// Everything from here is about where the site really is, such as https after a redirect from http.
	site := home.url
	port, _ := strconv.Atoi(site.Port())
	if port == 0 {
		port = map[string]int{"https": 443, "http": 80}[site.Scheme]
	}
	it := about{t.host, port, site.Scheme, "owasp"}
	var findings []store.ScanFinding
	if site.Scheme == "http" {
		findings = append(findings, it.found("high", "The site works without encryption", "Anyone on the same network can read what visitors send, including passwords, and change what they see.", u.String()+" did not send people to https", "Get a certificate, and send every http:// request to https://."))
	} else if port == 443 {
		plain := it
		plain.port, plain.protocol = 80, "http"
		findings = append(findings, checkPlainHTTP(ctx, t, plain, 8*time.Second)...)
	}
	findings = append(findings, checkHeaders(it, home)...)
	findings = append(findings, checkCookies(it, home)...)

	if allowed := home.header.Get("Access-Control-Allow-Origin"); allowed == elsewhere && strings.EqualFold(home.header.Get("Access-Control-Allow-Credentials"), "true") {
		findings = append(findings, it.found("high", "Any website can act as a signed-in visitor (CORS)", "The site tells browsers that every other website may read its pages using the visitor's session.",
			"Access-Control-Allow-Origin repeats whatever website asks, with Access-Control-Allow-Credentials: true", "Compare the Origin header with a fixed list of websites, and allow only those."))
	} else if np, err := fetch(ctx, client, http.MethodGet, site.String(), map[string]string{"Origin": "null"}); err == nil &&
		strings.EqualFold(strings.TrimSpace(np.header.Get("Access-Control-Allow-Origin")), "null") &&
		strings.EqualFold(strings.TrimSpace(np.header.Get("Access-Control-Allow-Credentials")), "true") {
		findings = append(findings, it.found("high", "Sandboxed pages can act as a signed-in visitor (CORS)", "The site trusts the null origin with credentials. Any website can send Origin: null from a sandboxed iframe and read signed-in responses.",
			"Access-Control-Allow-Origin: null with Access-Control-Allow-Credentials: true", "Never allow the null origin when Access-Control-Allow-Credentials is true; match only explicit trusted origins."))
	}
	if p, err := fetch(ctx, client, http.MethodTrace, site.String(), nil); err == nil && p.status == http.StatusOK && strings.Contains(p.body, "TRACE /") {
		findings = append(findings, it.found("low", "The TRACE method is on", "The server repeats back what it was sent, which can include sign-in details.", "TRACE "+site.Path+" was repeated back", "Turn TRACE off in the web server or gateway."))
	}

	root := site.Scheme + "://" + site.Host
	// Many sites answer every address with the same page. That page is not a leaked file.
	usual, _ := fetch(ctx, client, http.MethodGet, root+"/numbat-"+uuid.NewString(), nil)
	for _, leak := range leaks {
		p, err := fetch(ctx, client, http.MethodGet, root+leak.path, nil)
		if err != nil || p.status != http.StatusOK || (usual != nil && p.body == usual.body) || !leak.is(p) {
			continue
		}
		findings = append(findings, it.found(leak.severity, leak.title, leak.why, root+leak.path+" can be opened without signing in", leak.fix))
	}
	if p, err := send(ctx, client, http.MethodPost, root+"/graphql", map[string]string{"Content-Type": "application/json"}, `{"query":"{ __schema { queryType { name } } }"}`); err == nil && p.status == http.StatusOK && strings.Contains(p.body, `"__schema"`) {
		findings = append(findings, it.found("low", "Its GraphQL service describes itself to anyone", "This gives an attacker a list of everything they can ask for.", root+"/graphql answered a schema query", "Turn introspection off in production."))
	}
	if p, err := fetch(ctx, client, http.MethodGet, root+"/.well-known/security.txt", nil); err == nil && (p.status != http.StatusOK || !strings.Contains(strings.ToLower(p.body), "contact:")) {
		findings = append(findings, it.found("info", "It does not say where to report a security problem", "People who find a problem may give up, or tell everyone.", root+"/.well-known/security.txt was not found", "Publish a security.txt file with a contact address."))
	}
	if err := unfinished(ctx); err != nil {
		return nil, err
	}
	return finish("owasp", strings.TrimSuffix(u.String(), "/"), opts.CollectorName, started, map[string]any{"address": t.ip}, findings), nil
}

// blocksFraming reports whether X-Frame-Options or CSP frame-ancestors restricts framing.
// When frame-ancestors is present in CSP, it takes precedence over X-Frame-Options.
func blocksFraming(xfo, csp string) bool {
	for _, directive := range strings.Split(csp, ";") {
		fields := strings.Fields(directive)
		if len(fields) == 0 || !strings.EqualFold(fields[0], "frame-ancestors") {
			continue
		}
		if len(fields) < 2 {
			return false
		}
		for _, source := range fields[1:] {
			switch strings.ToLower(source) {
			case "*", "http:", "https:":
				return false
			}
		}
		return true
	}
	v := strings.TrimSpace(xfo)
	return strings.EqualFold(v, "DENY") || strings.EqualFold(v, "SAMEORIGIN")
}

func checkCookies(it about, p *page) []store.ScanFinding {
	var findings []store.ScanFinding
	for _, c := range p.cookies {
		if !sessionCookie.MatchString(c.Name) {
			continue // a preference is not worth stealing
		}
		var lacks []string
		if !c.HttpOnly {
			lacks = append(lacks, "HttpOnly")
		}
		if !c.Secure && p.url.Scheme == "https" {
			lacks = append(lacks, "Secure")
		}
		if c.SameSite == 0 || c.SameSite == http.SameSiteDefaultMode {
			lacks = append(lacks, "SameSite")
		}
		if len(lacks) > 0 {
			findings = append(findings, it.found("medium", fmt.Sprintf("The cookie %q is not fully protected", c.Name), "It looks like it keeps people signed in. A script, an unencrypted page or another website may be able to use it.",
				"It is missing "+strings.Join(lacks, ", "), "Set Secure, HttpOnly and SameSite=Lax on it."))
		}
	}
	return findings
}

// leak is a file or page that should never be public, and how to recognise the real thing.
type leak struct {
	path, severity, title, why, fix string
	is                              func(*page) bool
}

var (
	envLine       = regexp.MustCompile(`(?m)^\s*(export\s+)?[A-Z][A-Z0-9_]{2,}\s*=`)
	gitHead       = regexp.MustCompile(`^(ref: refs/|[0-9a-f]{40}\s*$)`)
	gitConfig     = regexp.MustCompile(`(?m)^\[(core|remote\s+"[^"]+")\]`)
	composeHeader = regexp.MustCompile(`(?m)^services:\s*$`)
	composeKey    = regexp.MustCompile(`(?m)^\s+(image|build|ports|environment):`)
	htpasswdLine  = regexp.MustCompile(`(?m)^[A-Za-z0-9._-]+:(\$apr1\$|\$2[aby]\$|\$5\$|\$6\$|\{SHA\})`)
	metricLine    = regexp.MustCompile(`(?m)^# (HELP|TYPE) \w`)
	sqlDump       = regexp.MustCompile(`(?i)\b(create table|insert into)\b`)
)

// has recognises a JSON document by a key at its top level.
func has(keys ...string) func(*page) bool {
	return func(p *page) bool {
		var doc map[string]json.RawMessage
		if json.Unmarshal([]byte(p.body), &doc) != nil {
			return false
		}
		for name := range doc {
			for _, key := range keys {
				if strings.EqualFold(name, key) {
					return true
				}
			}
		}
		return false
	}
}

func text(re *regexp.Regexp) func(*page) bool {
	return func(p *page) bool { return !p.isHTML() && re.MatchString(p.body) }
}

func containing(parts ...string) func(*page) bool {
	return func(p *page) bool {
		for _, part := range parts {
			if !strings.Contains(p.body, part) {
				return false
			}
		}
		return true
	}
}

const changeSecrets = " Change every password and key in it, because someone may already have a copy."

var leaks = []leak{
	{"/.env", "critical", "Its .env file is public", "These files hold passwords and keys.", "Stop the web server from sending files that start with a dot." + changeSecrets, text(envLine)},
	{"/.git/HEAD", "critical", "Its source code history is public", "The whole history can be downloaded, with any password that was ever saved in it.", "Remove the .git folder from the website." + changeSecrets, text(gitHead)},
	{"/.git/config", "critical", "Its Git configuration is public", "It can reveal repository addresses, branches and embedded tokens or credentials.", "Stop the web server from serving the .git folder." + changeSecrets, text(gitConfig)},
	{"/.htpasswd", "critical", "Its .htpasswd password file is public", "Anyone can download the usernames and password hashes and try to crack them offline.", "Move .htpasswd outside the web root and block access to dotfiles." + changeSecrets, text(htpasswdLine)},
	{"/docker-compose.yml", "high", "Its docker-compose.yml file is public", "It describes internal services, ports and often environment secrets or database passwords.", "Remove docker-compose.yml from the public web directory." + changeSecrets, func(p *page) bool {
		return !p.isHTML() && composeHeader.MatchString(p.body) && composeKey.MatchString(p.body)
	}},
	{"/web.config", "critical", "Its web.config file is public", "This file often holds database passwords and encryption keys.", "Turn request filtering back on in IIS." + changeSecrets, func(p *page) bool { return !p.isHTML() && strings.Contains(p.body, "<configuration") }},
	{"/appsettings.json", "critical", "Its appsettings.json file is public", "This file often holds database passwords and keys.", "Keep it out of the folder the website is served from, and move secrets to a key vault." + changeSecrets, has("ConnectionStrings", "Logging")},
	{"/backup.sql", "critical", "A copy of its database is public", "Anyone can download it.", "Delete it from the website, and find out who has downloaded it." + changeSecrets, text(sqlDump)},
	{"/actuator/env", "high", "Its settings are public (Spring Boot)", "The page lists the settings of the running application.", "Only allow monitoring systems to reach /actuator.", has("propertySources")},
	{"/debug/pprof/", "high", "Its debugging pages are public (Go)", "They show what is in memory, and can be used to slow the site down.", "Serve them only on the server itself.", containing("/debug/pprof/", "goroutine")},
	{"/server-status", "high", "Its status page is public (Apache)", "It lists the addresses of visitors and the pages they are opening.", "Only allow the server itself to open /server-status.", containing("Apache Server Status")},
	{"/phpinfo.php", "high", "Its PHP settings page is public", "It lists the settings, versions and folders of the server.", "Delete phpinfo.php.", containing("PHP Version", "Configuration")},
	{"/metrics", "medium", "Its metrics are public", "They show how the system is built and how busy it is.", "Only allow monitoring systems to reach /metrics.", text(metricLine)},
	{"/swagger.json", "low", "Its API description is public", "This is fine for a public API. For any other, it saves an attacker time.", "If the API is not meant for the public, ask people to sign in first.", has("openapi", "swagger")},
}
