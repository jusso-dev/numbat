package main

import "testing"

func TestDemoAndProductionNeverMix(t *testing.T) {
	const local, open, secret = "127.0.0.1:8480", ":8480", "a-secret-of-at-least-32-characters"
	for name, c := range map[string]struct {
		o  startupOptions
		ok bool
	}{
		"production":                         {startupOptions{Addr: open, EntraConfigured: true, SessionSecret: secret}, true},
		"production with an existing estate": {startupOptions{Addr: open, EntraConfigured: true, DeviceCount: 40, SessionSecret: secret}, true},
		"production without sign-in":         {startupOptions{Addr: open, SessionSecret: secret}, false},
		"production on sample data":          {startupOptions{Addr: open, EntraConfigured: true, HoldsDemoEstate: true, DeviceCount: 8, SessionSecret: secret}, false},
		"production without a secret":        {startupOptions{Addr: open, EntraConfigured: true}, false},
		"production with a weak secret":      {startupOptions{Addr: open, EntraConfigured: true, SessionSecret: "changeme"}, false},
		"demo on this machine":               {startupOptions{Addr: local, DemoMode: true}, true},
		"demo restarted":                     {startupOptions{Addr: local, DemoMode: true, HoldsDemoEstate: true, DeviceCount: 9}, true},
		"demo open to the network":           {startupOptions{Addr: open, DemoMode: true}, false},
		"demo behind a protected port":       {startupOptions{Addr: open, DemoMode: true, DemoAllowRemote: true}, true},
		"demo on a real estate":              {startupOptions{Addr: local, DemoMode: true, DeviceCount: 40}, false},
		"demo beside Entra ID":               {startupOptions{Addr: local, DemoMode: true, EntraConfigured: true}, false},
		"demo beside Microsoft Graph":        {startupOptions{Addr: local, DemoMode: true, GraphConfigured: true}, false},
	} {
		if err := c.o.validate(); (err == nil) != c.ok {
			t.Errorf("%s: got %v, want ok=%v", name, err, c.ok)
		}
	}
}
