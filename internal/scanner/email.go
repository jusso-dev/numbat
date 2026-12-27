package scanner

import (
	"context"
	"errors"
	"fmt"
	"net"
	"strings"

	"github.com/jusso-dev/numbat/internal/store"
	"golang.org/x/net/publicsuffix"
)

// mailDomain is the domain whose DNS records decide who may send email as a host. A website such as
// portal.agency.gov.au uses the records of agency.gov.au. It is empty for names that are not on the internet.
func mailDomain(host string) string {
	if _, icann := publicsuffix.PublicSuffix(host); !icann {
		return ""
	}
	domain, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return ""
	}
	return domain
}

// auditEmail checks whether other people can send email as a domain. A lookup that fails says nothing about the
// record, so then there is no result at all.
func auditEmail(ctx context.Context, domain string, r Resolver) ([]store.ScanFinding, error) {
	var findings []store.ScanFinding
	var failed error
	it := about{host: domain, category: "dns_email"}
	// record finds the TXT records that start with a version tag.
	record := func(name, version string) (records []string) {
		all, err := r.LookupTXT(ctx, name)
		failed = errors.Join(failed, lookupFailure(err))
		for _, t := range all {
			t = strings.TrimSpace(t)
			if first, _, _ := strings.Cut(strings.ToLower(t), ";"); strings.TrimSpace(first) == version || strings.HasPrefix(strings.ToLower(t), version+" ") {
				records = append(records, t)
			}
		}
		return records
	}

	spf := record(domain, "v=spf1")
	switch rule := spfRule(spf); {
	case len(spf) == 0:
		findings = append(findings, it.found("high", "There is no SPF record", "SPF says which servers may send email for the domain. Without it, receiving servers have less reason to turn away fakes.",
			domain+" has no TXT record that starts with v=spf1", "Publish one that lists your senders. For Microsoft 365 alone it is: v=spf1 include:spf.protection.outlook.com -all. If the domain sends no email, use: v=spf1 -all"))
	case len(spf) > 1:
		findings = append(findings, it.found("high", "There is more than one SPF record", "Receiving servers ignore SPF completely when a domain has two records.",
			strings.Join(spf, " | "), "Join them into one record."))
	case rule == "+all":
		findings = append(findings, it.found("high", "SPF lets any server send email as this domain", "The record ends by allowing everyone, which is worse than having no record.",
			spf[0], "End the record with -all, once every real sender is listed."))
	case rule == "?all" || rule == "":
		findings = append(findings, it.found("medium", "SPF does not say what to do with other senders", "The record lists your senders and then stops short of refusing everyone else.",
			spf[0], "End the record with -all, once every real sender is listed."))
	}
	if len(spf) == 1 {
		if lookups := spfDNSLookups(spf[0]); lookups > 10 {
			findings = append(findings, it.found("high", "SPF exceeds the 10 DNS lookup limit", "Receiving mail servers fail SPF with a permanent error once a record requires more than 10 DNS lookups, leaving the domain unprotected.",
				fmt.Sprintf("%d DNS-querying mechanisms in %s", lookups, spf[0]), "Remove unused senders or flatten SPF includes so the record stays at or below 10 DNS lookups."))
		}
	}

	dmarc := record("_dmarc."+domain, "v=dmarc1")
	switch policy := dmarcTags(dmarc); {
	case len(dmarc) == 0:
		findings = append(findings, it.found("high", "There is no DMARC policy", "DMARC tells receiving servers to refuse email that pretends to come from the domain. Without it, they decide for themselves.",
			"_dmarc."+domain+" has no TXT record", "Publish v=DMARC1; p=none; rua=mailto: and an address that someone reads. When the reports show only fakes failing, change to p=quarantine and then p=reject."))
	case len(dmarc) > 1:
		findings = append(findings, it.found("high", "There is more than one DMARC policy", "Receiving servers ignore DMARC completely when a domain has more than one policy record.",
			strings.Join(dmarc, " | "), "Keep a single v=DMARC1 TXT record at _dmarc."+domain+"."))
	case policy["p"] != "quarantine" && policy["p"] != "reject":
		findings = append(findings, it.found("high", "DMARC does not stop fake email", "The policy only asks for reports. Email that pretends to come from the domain is still delivered.",
			dmarc[0], "Read the reports. When only fakes fail, change p=none to p=quarantine and then p=reject."))
	case policy["sp"] == "none":
		findings = append(findings, it.found("medium", "DMARC does not cover sub-domains", "Fake email from the domain itself is refused, and fake email from any name under it is not.",
			dmarc[0], "Remove sp=none, so that sub-domains follow the main policy."))
	case policy["pct"] != "" && policy["pct"] != "100":
		findings = append(findings, it.found("medium", "DMARC only covers some email", "The policy asks receiving servers to apply it to a share of the email that fails.",
			dmarc[0], "Remove the pct tag, so that the policy covers everything."))
	}

	mx, err := r.LookupMX(ctx, domain)
	failed = errors.Join(failed, lookupFailure(err))
	receives := len(mx) > 1 || (len(mx) == 1 && mx[0].Host != ".")
	if receives && len(record("_mta-sts."+domain, "v=stsv1")) == 0 {
		findings = append(findings, it.found("low", "Email to the domain can be sent without encryption", "MTA-STS tells other mail servers to use encryption. Without it, someone on the network path can force them not to.",
			"_mta-sts."+domain+" has no TXT record", fmt.Sprintf("Publish an MTA-STS policy at https://mta-sts.%s/.well-known/mta-sts.txt, and the _mta-sts record that points to it.", domain)))
	}
	if receives && len(record("_smtp._tls."+domain, "v=tlsrptv1")) == 0 {
		findings = append(findings, it.found("low", "Mail servers have nowhere to report encryption failures", "TLS-RPT tells other mail servers where to send reports when encrypted email delivery fails.",
			"_smtp._tls."+domain+" has no TXT record", fmt.Sprintf("Publish a TLS-RPT TXT record at _smtp._tls.%s, such as: v=TLSRPTv1; rua=mailto:tls-reports@%s", domain, domain)))
	}
	if failed != nil {
		return nil, failed
	}
	return findings, nil
}

// lookupFailure is nil when DNS answered, even if the answer was that there is no such record.
func lookupFailure(err error) error {
	var dns *net.DNSError
	if errors.As(err, &dns) && dns.IsNotFound {
		return nil
	}
	return err
}

// spfRule finds how a record ends: "-all", "~all", "?all", "+all" or, when something else decides, "redirect".
// It is empty when the record does not say.
func spfRule(records []string) string {
	if len(records) != 1 {
		return ""
	}
	rule := ""
	for _, term := range strings.Fields(strings.ToLower(records[0]))[1:] {
		switch {
		case term == "all":
			return "+all"
		case strings.HasSuffix(term, "all") && len(term) == 4:
			return term
		case strings.HasPrefix(term, "redirect="):
			rule = "redirect"
		}
	}
	return rule
}

// spfDNSLookups counts the direct DNS-querying mechanisms and modifiers in one SPF record.
func spfDNSLookups(record string) int {
	fields := strings.Fields(strings.ToLower(record))
	if len(fields) < 2 {
		return 0
	}
	count := 0
	for _, term := range fields[1:] {
		term = strings.TrimLeft(term, "+-~?")
		switch {
		case term == "a", term == "mx", term == "ptr",
			strings.HasPrefix(term, "a:"), strings.HasPrefix(term, "a/"),
			strings.HasPrefix(term, "mx:"), strings.HasPrefix(term, "mx/"),
			strings.HasPrefix(term, "ptr:"),
			strings.HasPrefix(term, "include:"),
			strings.HasPrefix(term, "exists:"),
			strings.HasPrefix(term, "redirect="):
			count++
		}
	}
	return count
}

func dmarcTags(records []string) map[string]string {
	tags := map[string]string{}
	if len(records) == 0 {
		return tags
	}
	for _, part := range strings.Split(records[0], ";") {
		if name, value, ok := strings.Cut(part, "="); ok {
			tags[strings.ToLower(strings.TrimSpace(name))] = strings.ToLower(strings.TrimSpace(value))
		}
	}
	return tags
}
