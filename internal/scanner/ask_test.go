package scanner

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"io"
	"net"
	"net/http"
	"strings"
	"testing"
	"time"
)

// serve starts a service that talks to one caller at a time, and returns its port.
func serve(t *testing.T, talk func(c net.Conn)) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			_ = c.SetDeadline(time.Now().Add(5 * time.Second))
			talk(c)
			_ = c.Close()
		}
	}()
	return l.Addr().(*net.TCPAddr).Port
}

func says(reply string) func(net.Conn) {
	return func(c net.Conn) {
		_, _ = c.Read(make([]byte, 1024))
		_, _ = io.WriteString(c, reply)
	}
}

func unhex(t *testing.T, s string) string {
	t.Helper()
	b, err := hex.DecodeString(strings.ReplaceAll(s, " ", ""))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestOnlyAServiceThatAnswersHasNoPassword(t *testing.T) {
	me := target{host: "127.0.0.1", ip: "127.0.0.1"}
	web := func(status int, body string) func(net.Conn) {
		return func(c net.Conn) {
			if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
				return
			}
			resp := http.Response{StatusCode: status, ProtoMajor: 1, ProtoMinor: 1, Body: io.NopCloser(strings.NewReader(body)), ContentLength: int64(len(body)), Close: true}
			_ = resp.Write(c)
		}
	}
	vnc := func(version, types string) func(net.Conn) {
		return func(c net.Conn) {
			_, _ = io.WriteString(c, version)
			_, _ = io.ReadFull(c, make([]byte, 12))
			_, _ = io.WriteString(c, types)
		}
	}
	mongoOK := unhex(t, "00000000 646174616261736573 00 05000000 00 01 6f6b 00 000000000000f03f 00")
	mongoNo := unhex(t, "00000000 01 6f6b 00 0000000000000000 02 6572726d7367 00 01000000 00")
	for name, tc := range map[string]struct {
		service int
		talk    func(net.Conn)
		open    bool
	}{
		"Redis":                           {6379, says("+PONG\r\n"), true},
		"Redis with a password":           {6379, says("-NOAUTH Authentication required.\r\n"), false},
		"Redis that only trusts itself":   {6379, says("-DENIED Redis is running in protected mode\r\n"), false},
		"Memcached":                       {11211, says("VERSION 1.6.40\r\n"), true},
		"Memcached with sign-in":          {11211, says("CLIENT_ERROR unauthenticated\r\n"), false},
		"MongoDB":                         {27017, says(mongoOK), true},
		"MongoDB with a password":         {27017, says(mongoNo), false},
		"Elasticsearch":                   {9200, web(200, `{"version":{"lucene_version":"10.1"}}`), true},
		"Elasticsearch with a password":   {9200, web(401, `{"error":"lucene_version"}`), false},
		"some other website on that port": {9200, web(200, "<html>hello</html>"), false},
		"Docker":                          {2375, web(200, `{"ServerVersion":"29.1"}`), true},
		"Docker behind a proxy":           {2375, web(403, "<html>403 Forbidden</html>"), false},
		"VNC":                             {5900, vnc("RFB 003.008\n", "\x02\x02\x01"), true},
		"VNC with a password":             {5900, vnc("RFB 003.008\n", "\x01\x02"), false},
		"old VNC":                         {5900, vnc("RFB 003.003\n", "\x00\x00\x00\x01"), true},
		"old VNC with a password":         {5900, vnc("RFB 003.003\n", "\x00\x00\x00\x02"), false},
		"VNC that refuses":                {5900, vnc("RFB 003.008\n", "\x00"), false},
		"something that hangs up":         {6379, func(net.Conn) {}, false},
	} {
		// The question depends on the usual port, and the test is on another one.
		at := serve(t, tc.talk)
		var open bool
		switch tc.service {
		case 6379:
			open = bytes.HasPrefix(ask(t.Context(), me, at, time.Second, []byte("*1\r\n$4\r\nPING\r\n")), []byte("+PONG"))
		case 11211:
			open = bytes.HasPrefix(ask(t.Context(), me, at, time.Second, []byte("version\r\n")), []byte("VERSION "))
		case 27017:
			open = mongoSaysOK(ask(t.Context(), me, at, time.Second, mongoListDatabases()))
		case 9200:
			_, open = webAnswer(t.Context(), me, "http://", at, "/", `"lucene_version"`, time.Second)
		case 2375:
			_, open = webAnswer(t.Context(), me, "http://", at, "/info", `"ServerVersion"`, time.Second)
		case 5900:
			open = vncHasNoPassword(t.Context(), me, at, time.Second)
		}
		if open != tc.open {
			t.Errorf("%s: open=%v", name, open)
		}
	}
	if _, open := answersWithoutPassword(t.Context(), me, 443, time.Second); open {
		t.Error("a port with no question for it cannot be open")
	}
}

func TestFileSharingAndRemoteDesktopReplies(t *testing.T) {
	smb1 := func(dialect string) []byte {
		return []byte(unhex(t, "00000055 ff534d42 72 00000000 98 0128 000000000000000000000000 0000 0000 0000 0000 11"+dialect+"00"))
	}
	if !smb1IsOn(smb1("0000")) || smb1IsOn(smb1("ffff")) || smb1IsOn(nil) || smb1IsOn([]byte("\x00\x00\x00\x04\xfeSMB")) {
		t.Error("SMBv1 is on when the server chooses it, and only then")
	}
	if len(smb1Hello) != 4+int(smb1Hello[3]) {
		t.Errorf("the SMBv1 question says it has %d bytes, and has %d", smb1Hello[3], len(smb1Hello)-4)
	}
	smb2 := func(mode byte) []byte {
		b := make([]byte, 4+64+8)
		copy(b[4:], "\xfeSMB")
		b[4+64], b[4+64+2] = 65, mode
		return b
	}
	for mode, want := range map[byte]bool{1: false, 3: true} {
		if required, known := smbSigning(smb2(mode)); !known || required != want {
			t.Errorf("mode %d: required=%v known=%v", mode, required, known)
		}
	}
	if _, known := smbSigning([]byte("HTTP/1.1 400 Bad Request")); known {
		t.Error("something else on the port was taken for file sharing")
	}
	rdp := func(kind, code string) []byte {
		return []byte(unhex(t, "03000013 0e d0 0000 1234 00 "+kind+" 00 0800 "+code+"000000"))
	}
	for name, tc := range map[string]struct {
		reply         []byte
		needed, known bool
	}{
		"it insists":              {rdp("03", "05"), true, true},
		"it accepts":              {rdp("02", "01"), false, true},
		"it is too old to know":   {rdp("03", "02"), false, true},
		"older still":             {[]byte(unhex(t, "0300000b 06 d0 0000 1234 00")), false, true},
		"it is not RDP at all":    {[]byte("HTTP/1.1 400"), false, false},
		"it did not say anything": {nil, false, false},
	} {
		if needed, known := rdpNeedsSignIn(tc.reply); needed != tc.needed || known != tc.known {
			t.Errorf("%s: needed=%v known=%v", name, needed, known)
		}
	}
}
