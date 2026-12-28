package scanner

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

// LANOptions describes a scan of a local network.
type LANOptions struct {
	TargetCIDR    string
	Ports         []int
	Timeout       time.Duration
	CollectorName string
}

// maxHosts keeps one scan to a /24, so it finishes quickly and does not flood a network.
const maxHosts = 256

var lanPorts = []int{21, 22, 23, 80, 135, 139, 443, 445, 1433, 2375, 3306, 3389, 5432, 5900, 5985, 5986, 6379, 8080, 9100, 9200, 11211, 27017}

var lanServices = map[int]service{
	21:   {"FTP is on", "medium", "FTP sends passwords and files without encryption.", "Turn it off, or replace it with SFTP."},
	23:   {"Telnet is on", "high", "Telnet sends passwords without encryption, so anyone on the network can read them.", "Turn it off, and use SSH."},
	80:   {"It has a web page without encryption", "low", "If people sign in to this page, anyone on the network can read the password.", "Turn on HTTPS for it, or turn the page off."},
	445:  {"File sharing is on (SMB)", "medium", "Ransomware spreads from one machine to the next through file sharing.", "Turn it off if nothing needs it. If something does, require SMB signing and turn off SMBv1."},
	1433: {"Microsoft SQL Server can be reached", "medium", "Any machine on this network can try passwords against it.", "Only let the applications that use it connect."},
	3306: {"MySQL can be reached", "medium", "Any machine on this network can try passwords against it.", "Only let the applications that use it connect."},
	3389: {"Remote Desktop is on (RDP)", "medium", "An attacker with one password can use it to move from machine to machine.", "Only let administrators' machines connect, and require Network Level Authentication."},
	5432: {"PostgreSQL can be reached", "medium", "Any machine on this network can try passwords against it.", "Only let the applications that use it connect."},
	5900: {"VNC remote control is on", "high", "VNC often has a weak password or none, and gives full control of the screen.", "Turn it off."},
	5985: {"Windows remote management is on (WinRM)", "medium", "An attacker with one password can use it to run commands from another machine.", "Only let administrators' machines connect."},
	5986: {"Windows remote management is on (WinRM HTTPS)", "medium", "An attacker with one password can use it to run commands from another machine.", "Only let administrators' machines connect."},

	2375:  {"Docker can be reached without encryption", "high", "Whoever can use this port controls the server.", "Turn it off, or require certificates."},
	6379:  {"Redis can be reached", "medium", "Any machine on this network can try passwords against it.", "Only let the applications that use it connect."},
	9200:  {"Elasticsearch can be reached", "medium", "Any machine on this network can try passwords against it.", "Only let the applications that use it connect."},
	11211: {"Memcached can be reached", "medium", "It keeps copies of data for applications, and usually has no password.", "Only let the applications that use it connect."},
	27017: {"MongoDB can be reached", "medium", "Any machine on this network can try passwords against it.", "Only let the applications that use it connect."},
}

// unprotected replaces what lanServices says about a service that let the scanner in.
var unprotected = map[int]service{
	2375:  {"Docker lets anybody control it", "critical", "Any machine on this network can take over the server through it.", "Turn it off now, or require certificates. Then check the server for containers nobody recognises."},
	5900:  {"VNC remote control has no password", "critical", "Anyone on this network can see and use the screen.", "Turn it off now."},
	6379:  {"Redis has no password", "high", "Any machine on this network can read and change what is in it, and can often take over the server through it.", "Set a password, and only let the applications that use it connect."},
	9200:  {"Elasticsearch has no password", "high", "Any machine on this network can read, change and delete what is in it.", "Turn on sign-in, and only let the applications that use it connect."},
	11211: {"Memcached has no password", "medium", "Any machine on this network can read and change what it holds, which often includes signed-in sessions.", "Make it listen only to the applications that use it."},
	27017: {"MongoDB has no password", "high", "Any machine on this network can read, change and delete what is in it.", "Turn on sign-in, and only let the applications that use it connect."},
}

var plainPorts = map[int]string{22: "SSH", 135: "Windows RPC", 139: "NetBIOS", 443: "HTTPS", 8080: "a web service", 9100: "a printer"}

// RunLANScan lists the machines that answer on a local network, and what each one offers to the others.
func RunLANScan(ctx context.Context, opts LANOptions) (*store.ScanRun, error) {
	started := time.Now().UTC()
	hosts, network, err := expandTargetHosts(opts.TargetCIDR)
	if err != nil {
		return nil, err
	}
	ports := opts.Ports
	if len(ports) == 0 {
		ports = lanPorts
	}
	timeout := cmp.Or(opts.Timeout, 500*time.Millisecond)

	perHost := make([][]store.ScanFinding, len(hosts))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 32)
	for i, ip := range hosts {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			t := target{host: ip, ip: ip}
			for _, port := range scanTCPPorts(ctx, t, ports, timeout) {
				it := about{ip, port, "tcp", "lan_host"}
				evidence := fmt.Sprintf("%s accepted a connection", t.address(port))
				banner := grabServiceBanner(ctx, t, port, timeout)
				if banner != "" {
					evidence += ", and said: " + banner
				}
				var f store.ScanFinding
				if said, open := answersWithoutPassword(ctx, t, port, timeout); open {
					s := unprotected[port]
					f = it.found(s.severity, s.name, s.why, evidence+", and "+said, s.fix)
				} else if s, ok := lanServices[port]; ok {
					f = it.found(s.severity, s.name, s.why, evidence, s.fix)
				} else {
					f = it.found("info", fmt.Sprintf("It offers %s", cmp.Or(plainPorts[port], fmt.Sprintf("something on port %d", port))), "This is normal for many machines.", evidence, "Turn it off if nobody uses it.")
				}
				f.Metadata = lanFindingMetadata(banner, f.Title, port)
				perHost[i] = append(perHost[i], f)
				perHost[i] = append(perHost[i], closerLook(ctx, t, port, it, timeout)...)
			}
		})
	}
	wg.Wait()
	if err := unfinished(ctx); err != nil {
		return nil, err
	}

	answered := 0
	for _, found := range perHost {
		if len(found) > 0 {
			answered++
		}
	}
	summary := map[string]any{"hosts_checked": len(hosts), "hosts_answered": answered, "ports_checked": len(ports)}
	return finish("lan", network, cmp.Or(opts.CollectorName, "numbat-lan-collector"), started, summary, slices.Concat(perHost...)), nil
}

// expandTargetHosts lists the addresses to try, and the network in its usual form.
func expandTargetHosts(network string) ([]string, string, error) {
	network = strings.TrimSpace(network)
	if ip, err := netip.ParseAddr(network); err == nil {
		network = netip.PrefixFrom(ip.Unmap(), ip.Unmap().BitLen()).String()
	}
	prefix, err := netip.ParsePrefix(network)
	if err != nil {
		return nil, "", fmt.Errorf("%q is not a network; write it like 192.168.1.0/24", network)
	}
	prefix = prefix.Masked()
	switch {
	case !prefix.Addr().Is4():
		return nil, "", errors.New("only IPv4 networks can be scanned")
	case prefix.Addr().IsLinkLocalUnicast() || prefix.Addr().IsMulticast() || prefix.Addr().IsUnspecified():
		return nil, "", fmt.Errorf("%s is not a network Numbat will scan", prefix)
	case prefix.Bits() < 24:
		return nil, "", fmt.Errorf("%s is too big for one scan; use a /24 (%d addresses) or smaller", prefix, maxHosts)
	}
	var hosts []string
	for ip := prefix.Addr(); prefix.Contains(ip); ip = ip.Next() {
		hosts = append(hosts, ip.String())
	}
	if prefix.Bits() == 24 {
		hosts = hosts[1 : len(hosts)-1] // the network and broadcast addresses are not machines
	} // in a smaller range they can be, because it may be only a part of the network
	return hosts, prefix.String(), nil
}

// grabServiceBanner performs a passive, short-timeout read on an open TCP service to capture
// server-initiated banners (such as SSH, SMTP, FTP) sanitised to printable ASCII.
func grabServiceBanner(ctx context.Context, t target, port int, timeout time.Duration) string {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", t.address(port))
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	buf := make([]byte, 256)
	n, err := conn.Read(buf)
	if n <= 0 || (err != nil && n == 0) {
		return ""
	}
	return sanitiseBanner(string(buf[:n]), 128)
}

func sanitiseBanner(raw string, maxLen int) string {
	var b strings.Builder
	prevSpace := false
	for _, r := range raw {
		if r == '\r' || r == '\n' || r == '\t' || r == ' ' {
			if !prevSpace && b.Len() > 0 {
				b.WriteByte(' ')
				prevSpace = true
			}
			continue
		}
		if r >= 0x20 && r <= 0x7E {
			b.WriteRune(r)
			prevSpace = false
		}
		if b.Len() >= maxLen {
			break
		}
	}
	return strings.TrimSpace(b.String())
}

func lanFindingMetadata(banner, title string, port int) map[string]any {
	meta := map[string]any{}
	if banner != "" {
		meta["banner"] = banner
	}
	if s, ok := unprotected[port]; ok && s.name == title {
		meta[noPasswordKey] = true
	}
	if len(meta) == 0 {
		return nil
	}
	return meta
}
