package main

import (
	"errors"
	"fmt"
	"net"

	"github.com/jusso-dev/numbat/internal/secrets"
)

// startupOptions is what decides whether it is safe to serve this database in this mode.
type startupOptions struct {
	Addr            string
	DemoMode        bool
	DemoAllowRemote bool
	EntraConfigured bool
	GraphConfigured bool
	SessionSecret   string
	HoldsDemoEstate bool
	DeviceCount     int
}

// validate stops demo mode, where anyone can sign in as an administrator, from ever meeting real data,
// and stops sample data from being served as a real estate.
func (o startupOptions) validate() error {
	if !o.DemoMode {
		if o.HoldsDemoEstate {
			return errors.New("this database holds the sample estate. Point NUMBAT_DB_PATH at a new file for production, or set NUMBAT_DEMO_MODE=true to keep evaluating")
		}
		if !o.EntraConfigured {
			return errors.New("nobody could sign in. Set NUMBAT_ENTRA_TENANT_ID, NUMBAT_ENTRA_CLIENT_ID and NUMBAT_ENTRA_REDIRECT_URI, or set NUMBAT_DEMO_MODE=true to evaluate Numbat with sample data")
		}
		if len(o.SessionSecret) < secrets.MinLength {
			return fmt.Errorf("set NUMBAT_SESSION_SECRET to at least %d random characters, and keep it in Azure Key Vault or your own secret store. It protects sessions, the audit log and the Auto-Heal signing key. You can make one with: openssl rand -base64 48", secrets.MinLength)
		}
		return nil
	}
	if o.EntraConfigured || o.GraphConfigured {
		return errors.New("demo mode lets anyone sign in as an administrator, so it cannot run alongside Entra ID or Microsoft Graph settings. Remove one or the other")
	}
	if o.DeviceCount > 0 && !o.HoldsDemoEstate {
		return errors.New("this database holds a real estate, and demo mode would let anyone sign in to it as an administrator. Use a different NUMBAT_DB_PATH for the demo")
	}
	if !o.DemoAllowRemote && !isLoopback(o.Addr) {
		return errors.New("demo mode has no passwords, so it only listens on this machine by default. Use --addr 127.0.0.1:8480, or set NUMBAT_DEMO_ALLOW_REMOTE=true if the port is protected some other way")
	}
	return nil
}

func isLoopback(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "localhost" || (ip != nil && ip.IsLoopback())
}
