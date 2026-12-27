package scanner

import (
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
	"github.com/jusso-dev/numbat/internal/when"
)

const day = 24 * time.Hour

// checkCertificate says what a visitor's browser would object to, and what is about to go wrong.
func checkCertificate(it about, chain []*x509.Certificate, name string, roots *x509.CertPool, now time.Time) []store.ScanFinding {
	var findings []store.ScanFinding
	leaf := chain[0]
	expires := when.Date(leaf.NotAfter)
	renew := "Renew it, and set up automatic renewal so that this does not happen again."

	// Renewal normally happens with a third of the lifetime left, so a quarter means it did not.
	left, soon := leaf.NotAfter.Sub(now), min(30*day, leaf.NotAfter.Sub(leaf.NotBefore)/4)
	switch {
	case left <= 0:
		findings = append(findings, it.found("high", "Its certificate has expired", "Browsers warn people away, and people who click past the warning cannot tell the real site from a fake.", "It expired on "+expires, renew))
	case left <= 7*day && soon > 7*day:
		findings = append(findings, it.found("high", "Its certificate is about to expire", "When it does, browsers will warn people away.", "It expires on "+expires, renew))
	case left <= soon:
		findings = append(findings, it.found("medium", "Its certificate expires soon", "Automatic renewal would have replaced it by now.", "It expires on "+expires, renew))
	}

	if name != "" {
		if err := leaf.VerifyHostname(name); err != nil {
			findings = append(findings, it.found("medium", "Its certificate is for a different name", "Browsers warn people away.", err.Error(), "Get a certificate that includes "+name+"."))
		}
	}

	at := now
	if at.After(leaf.NotAfter) || at.Before(leaf.NotBefore) {
		at = leaf.NotBefore.Add(leaf.NotAfter.Sub(leaf.NotBefore) / 2) // its dates have been dealt with
	}
	between := x509.NewCertPool()
	for _, c := range chain[1:] {
		between.AddCert(c)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: between, CurrentTime: at}); err != nil {
		if leaf.Subject.String() == leaf.Issuer.String() {
			findings = append(findings, it.found("medium", "Its certificate is self-signed", "Nobody has checked who runs this site, so browsers warn people away.", "Issued by "+leaf.Issuer.String(), "Get a certificate from a public authority, or from your own for an internal site."))
		} else {
			findings = append(findings, it.found("medium", "Its certificate is not from an authority this server trusts", "Browsers may warn people away. This is expected if your organisation runs its own authority and this server has not been told about it.",
				err.Error(), "Install the full certificate chain. If the authority is yours, add it to the servers and endpoints that need it."))
		}
	}

	if key, ok := leaf.PublicKey.(*rsa.PublicKey); ok && key.N.BitLen() < 2048 {
		findings = append(findings, it.found("high", "Its certificate uses a key that is too short", "Keys under 2048 bits can be broken.", fmt.Sprintf("A %d-bit RSA key", key.N.BitLen()), "Get a new certificate with an ECDSA key, or an RSA key of at least 2048 bits."))
	}
	return findings
}
