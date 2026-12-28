package scanner

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"sync"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

// ExternalOptions describes a scan of one host from the outside.
type ExternalOptions struct {
	Target        string
	Ports         []int
	HTTPSPort     int // 443 unless a test says otherwise
	SkipDNS       bool
	Timeout       time.Duration
	CollectorName string
	Resolver      Resolver
	Roots         *x509.CertPool // the server's own list of authorities, unless a test says otherwise
}

// externalPorts are services that should not face the internet, and the web and mail ports that may.
var externalPorts = []int{21, 22, 23, 25, 80, 443, 445, 1433, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8080, 8443, 9200, 11211, 27017}

type service struct {
	name, severity, why, fix string
}

const privateData = "Databases should only be reached by the applications that use them. This one accepts connections from anywhere."

var exposedServices = map[int]service{
	21:    {"FTP", "high", "FTP sends passwords and files without encryption.", "Close it, and move file transfers to SFTP or cloud storage that people sign in to."},
	22:    {"SSH", "medium", "Attackers try passwords against SSH all day.", "Allow only your VPN or a bastion host to reach it, and allow only keys."},
	23:    {"Telnet", "critical", "Telnet sends passwords without encryption, and automated attacks look for it constantly.", "Close it now, and use SSH."},
	445:   {"Windows file sharing (SMB)", "critical", "Ransomware spreads through this service. Almost nobody needs it open to the internet.", "Block port 445 at the firewall now."},
	1433:  {"Microsoft SQL Server", "critical", privateData, "Block port 1433 at the firewall. In Azure, use a private endpoint."},
	2375:  {"Docker without encryption", "critical", "Anyone who can reach this port controls the server.", "Close it now, and check the server for containers nobody recognises."},
	3306:  {"MySQL", "critical", privateData, "Block port 3306 at the firewall. In Azure, use a private endpoint."},
	3389:  {"Remote Desktop (RDP)", "high", "Attackers guess passwords against Remote Desktop, and it is a common way in for ransomware.", "Close it to the internet, and reach it through Azure Bastion, Entra Private Access or a VPN with MFA."},
	5432:  {"PostgreSQL", "critical", privateData, "Block port 5432 at the firewall. In Azure, use a private endpoint."},
	5900:  {"VNC remote control", "critical", "VNC often has a weak password or none, and gives full control of the screen.", "Close it now."},
	5985:  {"Windows remote management (WinRM)", "high", "This service runs commands on the server for anyone with a password.", "Close it to the internet."},
	5986:  {"Windows remote management (WinRM HTTPS)", "high", "This service runs commands on the server for anyone with a password.", "Close it to the internet."},
	6379:  {"Redis", "critical", privateData + " Redis often has no password.", "Block port 6379 at the firewall, and set a password."},
	9200:  {"Elasticsearch", "critical", privateData, "Block port 9200 at the firewall, and turn on sign-in."},
	11211: {"Memcached", "high", privateData, "Block port 11211 at the firewall."},
	27017: {"MongoDB", "critical", privateData, "Block port 27017 at the firewall, and turn on sign-in."},
}

// RunExternalScan checks what a host shows to the internet: open ports, its certificate and encryption, whether
// its website insists on encryption, and whether anyone can send email as its domain.
func RunExternalScan(ctx context.Context, opts ExternalOptions) (*store.ScanRun, error) {
	started := time.Now().UTC()
	if opts.Resolver == nil {
		opts.Resolver = net.DefaultResolver
	}
	t, err := resolve(ctx, cleanHost(opts.Target), opts.Resolver)
	if err != nil {
		return nil, err
	}
	ports := opts.Ports
	if len(ports) == 0 {
		ports = externalPorts
	}
	timeout := cmp.Or(opts.Timeout, 2*time.Second)
	httpsPort := cmp.Or(opts.HTTPSPort, 443)

	var findings []store.ScanFinding
	missed := []string{}
	open := scanTCPPorts(ctx, t, ports, timeout)
	for _, port := range open {
		it := about{host: t.host, port: port, protocol: "tcp", category: "port"}
		evidence := fmt.Sprintf("%s accepted a connection", t.address(port))
		if s, ok := exposedServices[port]; ok {
			f := it.found(s.severity, s.name+" is open to the internet", s.why, evidence, s.fix)
			if said, open := answersWithoutPassword(ctx, t, port, timeout); open {
				f.Evidence += ", and " + said
				f.Metadata = map[string]any{noPasswordKey: true}
			}
			findings = append(findings, f)
		} else if port != 25 && port != 80 && port != httpsPort {
			findings = append(findings, it.found("info", fmt.Sprintf("Port %d is open", port), "Numbat does not know what this port is for.", evidence, "Check that it is meant to be public."))
		}
	}

	summary := map[string]any{"address": t.ip, "ports_open": open, "ports_checked": len(ports)}
	if slices.Contains(open, httpsPort) {
		if tlsFindings, names, err := inspectTLS(ctx, t, httpsPort, timeout, opts.Roots); err != nil {
			missed = append(missed, "tls")
		} else {
			findings = append(findings, tlsFindings...)
			summary["certificate_names"] = names
		}
		base := fmt.Sprintf("https://%s", net.JoinHostPort(t.host, fmt.Sprint(httpsPort)))
		if httpsPort == 443 {
			base = "https://" + t.host
		}
		page, err := fetch(ctx, t.client(3*timeout, looseTLS()), http.MethodGet, base+"/", nil)
		if err != nil {
			missed = append(missed, "header")
		} else {
			findings = append(findings, checkHeaders(about{t.host, httpsPort, "https", "header"}, page)...)
		}
	}
	if slices.Contains(open, 80) {
		findings = append(findings, checkPlainHTTP(ctx, t, about{t.host, 80, "http", "header"}, 3*timeout)...)
	}

	if domain := mailDomain(t.host); domain != "" && !opts.SkipDNS {
		if email, err := auditEmail(ctx, domain, opts.Resolver); err != nil {
			missed = append(missed, "dns_email")
		} else {
			findings = append(findings, email...)
		}
		summary["email_domain"] = domain
	}
	if err := unfinished(ctx); err != nil {
		return nil, err
	}
	summary[notChecked] = missed
	return finish("external", t.host, opts.CollectorName, started, summary, findings), nil
}

// scanTCPPorts lists which ports accept a connection, in order.
func scanTCPPorts(ctx context.Context, t target, ports []int, timeout time.Duration) []int {
	var (
		mu   sync.Mutex
		wg   sync.WaitGroup
		open = []int{}
	)
	slots := make(chan struct{}, 24)
	for _, port := range ports {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			d := net.Dialer{Timeout: timeout}
			conn, err := d.DialContext(ctx, "tcp", t.address(port))
			if err != nil {
				return
			}
			_ = conn.Close()
			mu.Lock()
			open = append(open, port)
			mu.Unlock()
		})
	}
	wg.Wait()
	slices.Sort(open)
	return open
}

// looseTLS accepts any certificate and any version, because the point is to look at them. Nothing that is sent
// or believed depends on the connection being private.
func looseTLS() *http.Transport {
	return &http.Transport{TLSClientConfig: anyTLS("")}
}

func anyTLS(host string) *tls.Config {
	suites := []uint16{}
	for _, s := range slices.Concat(tls.CipherSuites(), tls.InsecureCipherSuites()) {
		suites = append(suites, s.ID)
	}
	return &tls.Config{ServerName: host, InsecureSkipVerify: true, MinVersion: tls.VersionTLS10, CipherSuites: suites} // #nosec G402
}

// inspectTLS looks at a certificate, its other names, and the oldest encryption the server will still accept.
func inspectTLS(ctx context.Context, t target, port int, timeout time.Duration, roots *x509.CertPool) (findings []store.ScanFinding, names []string, err error) {
	it := about{t.host, port, "tls", "tls"}
	name := t.host
	if net.ParseIP(name) != nil {
		name = ""
	}
	connect := func(change func(*tls.Config)) (*tls.ConnectionState, error) {
		conf := anyTLS(name)
		change(conf)
		d := tls.Dialer{NetDialer: &net.Dialer{Timeout: timeout}, Config: conf}
		dialCtx, cancel := context.WithTimeout(ctx, 2*timeout)
		defer cancel()
		conn, err := d.DialContext(dialCtx, "tcp", t.address(port))
		if err != nil {
			return nil, err
		}
		defer conn.Close()
		state := conn.(*tls.Conn).ConnectionState()
		return &state, nil
	}

	best, err := connect(func(*tls.Config) {})
	if err != nil {
		return nil, nil, err
	}
	if len(best.PeerCertificates) == 0 {
		return nil, nil, errors.New("no certificate was sent")
	}
	const useModern = "Allow only TLS 1.2 and TLS 1.3."
	if best.Version < tls.VersionTLS12 {
		findings = append(findings, it.found("high", "It only offers old, broken encryption", "Current browsers refuse to connect. Someone on the network path could read the traffic of any that do.",
			"The newest it offers is "+tls.VersionName(best.Version), useModern))
	} else if old, err := connect(func(c *tls.Config) { c.MaxVersion = tls.VersionTLS11 }); err == nil {
		findings = append(findings, it.found("medium", "It still accepts old encryption", "TLS 1.0 and 1.1 have known flaws. An old or misled client could still use them here.",
			"It accepted "+tls.VersionName(old.Version), useModern))
	}
	if weak, err := connect(func(c *tls.Config) {
		c.MaxVersion = tls.VersionTLS12
		c.CipherSuites = nil
		for _, s := range tls.InsecureCipherSuites() {
			c.CipherSuites = append(c.CipherSuites, s.ID)
		}
	}); err == nil {
		findings = append(findings, it.found("low", "It accepts weak ciphers", "Some ciphers do not protect past traffic if the key is stolen, or have known flaws.",
			"It accepted "+tls.CipherSuiteName(weak.CipherSuite), "Allow only ECDHE ciphers with AES-GCM or ChaCha20."))
	}

	leaf := best.PeerCertificates[0]
	for _, n := range leaf.DNSNames {
		if n = cleanHost(n); n != "" && n != t.host && !slices.Contains(names, n) {
			names = append(names, n)
		}
	}
	slices.Sort(names)
	return append(findings, checkCertificate(it, best.PeerCertificates, name, roots, time.Now())...), names, nil
}
