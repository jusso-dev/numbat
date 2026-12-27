package scanner

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"math"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

// An open port says little. These ask a service one harmless question, to tell "it can be reached" from "it lets anybody
// in". They never try a password, and they change nothing.

// noPasswordKey marks a finding about a service that answered without a password.
const noPasswordKey = "no_password"

// answersWithoutPassword reports whether a service lets anybody in, and what it said.
func answersWithoutPassword(ctx context.Context, t target, port int, timeout time.Duration) (said string, open bool) {
	switch port {
	case 2375:
		// A proxy in front of Docker often lets anybody read its version, and nothing else.
		return webAnswer(ctx, t, "http://", port, "/info", `"ServerVersion"`, timeout)
	case 5900:
		return "it offers a session with no password", vncHasNoPassword(ctx, t, port, timeout)
	case 6379:
		out := ask(ctx, t, port, timeout, []byte("*1\r\n$4\r\nPING\r\n"))
		return "it answered a PING without a password", bytes.HasPrefix(out, []byte("+PONG"))
	case 9200:
		return webAnswer(ctx, t, "http://", port, "/", `"lucene_version"`, timeout)
	case 11211:
		out := ask(ctx, t, port, timeout, []byte("version\r\n"))
		return "it gave its version without a password", bytes.HasPrefix(out, []byte("VERSION "))
	case 27017:
		return "it listed its databases without a password", mongoSaysOK(ask(ctx, t, port, timeout, mongoListDatabases()))
	}
	return "", false
}

// ask sends some bytes to a service, and returns the first thing it says back.
func ask(ctx context.Context, t target, port int, timeout time.Duration, question []byte) []byte {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", t.address(port))
	if err != nil {
		return nil
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(2 * timeout))
	if _, err := conn.Write(question); err != nil {
		return nil
	}
	buf := make([]byte, 4096)
	n, _ := conn.Read(buf)
	return buf[:n]
}

func webAnswer(ctx context.Context, t target, scheme string, port int, path, proof string, timeout time.Duration) (string, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, scheme+t.address(port)+path, nil)
	if err != nil {
		return "", false
	}
	onIP := target{host: t.ip, ip: t.ip}
	resp, err := onIP.client(3*timeout, looseTLS()).Do(req)
	if err != nil {
		return "", false
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	return "it answered GET " + path + " without a password", resp.StatusCode == http.StatusOK && strings.Contains(string(body), proof)
}

// vncHasNoPassword goes as far as the list of ways to sign in, and leaves. Type 1 is no password at all.
func vncHasNoPassword(ctx context.Context, t target, port int, timeout time.Duration) bool {
	d := net.Dialer{Timeout: timeout}
	conn, err := d.DialContext(ctx, "tcp", t.address(port))
	if err != nil {
		return false
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(3 * timeout))
	hello := make([]byte, 12) // "RFB 003.008\n"
	if _, err := io.ReadFull(conn, hello); err != nil || !bytes.HasPrefix(hello, []byte("RFB 003.")) {
		return false
	}
	if _, err := conn.Write(hello); err != nil {
		return false
	}
	if string(hello[8:11]) < "007" {
		kind := make([]byte, 4) // the oldest version chooses by itself
		_, err := io.ReadFull(conn, kind)
		return err == nil && binary.BigEndian.Uint32(kind) == 1
	}
	count := make([]byte, 1)
	if _, err := io.ReadFull(conn, count); err != nil {
		return false
	}
	kinds := make([]byte, count[0])
	_, err = io.ReadFull(conn, kinds)
	return err == nil && slices.Contains(kinds, 1)
}

// mongoListDatabases asks for the databases called "-", which there are none of. MongoDB only answers people who are
// allowed to list them.
func mongoListDatabases() []byte {
	str := func(name, value string) []byte {
		b := append([]byte{0x02}, name+"\x00"...)
		b = binary.LittleEndian.AppendUint32(b, uint32(len(value)+1))
		return append(b, value+"\x00"...)
	}
	doc := func(parts ...[]byte) []byte {
		body := append(bytes.Join(parts, nil), 0)
		return append(binary.LittleEndian.AppendUint32(nil, uint32(len(body)+4)), body...)
	}
	query := doc(
		append([]byte("\x10listDatabases\x00"), 1, 0, 0, 0),
		[]byte("\x08nameOnly\x00\x01"),
		append([]byte("\x03filter\x00"), doc(str("name", "-"))...),
		str("$db", "admin"),
	)
	const header, opMsg = 16, 2013
	msg := binary.LittleEndian.AppendUint32(nil, uint32(header+4+1+len(query)))
	msg = binary.LittleEndian.AppendUint32(msg, 1)
	msg = binary.LittleEndian.AppendUint32(msg, 0)
	msg = binary.LittleEndian.AppendUint32(msg, opMsg)
	msg = binary.LittleEndian.AppendUint32(msg, 0) // no flags
	return append(append(msg, 0), query...)
}

func mongoSaysOK(reply []byte) bool {
	ok := binary.LittleEndian.AppendUint64([]byte("\x01ok\x00"), math.Float64bits(1))
	return bytes.Contains(reply, []byte("databases\x00")) && bytes.Contains(reply, ok)
}

// smb1Hello offers only the version of file sharing from the 1990s.
var smb1Hello = append([]byte{0, 0, 0, 47,
	0xff, 'S', 'M', 'B', 0x72, 0, 0, 0, 0, 0x18, 0x01, 0x28, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xfe, 0xff, 0, 0, 0, 0,
	0, 12, 0, 0x02}, "NT LM 0.12\x00"...)

// smb1IsOn reports whether a server agreed to it.
func smb1IsOn(reply []byte) bool {
	const start = 4 // the length comes first
	return len(reply) >= start+35 && bytes.HasPrefix(reply[start:], []byte("\xffSMB\x72")) && reply[start+32] > 0 &&
		binary.LittleEndian.Uint16(reply[start+33:]) != 0xffff
}

// smb2Hello offers versions 2.0.2 to 3.0.2.
func smb2Hello() []byte {
	msg := make([]byte, 64, 128)
	copy(msg, "\xfeSMB")
	msg[4], msg[14] = 64, 1 // the size of this header, and one credit
	versions := []uint16{0x0202, 0x0210, 0x0300, 0x0302}
	msg = binary.LittleEndian.AppendUint16(msg, 36)
	msg = binary.LittleEndian.AppendUint16(msg, uint16(len(versions)))
	msg = binary.LittleEndian.AppendUint16(msg, 1) // this side can sign
	msg = append(msg, make([]byte, 2+4)...)
	msg = append(msg, "numbat-scanner--"...) // it has to be 16 bytes, and can be anything
	msg = append(msg, make([]byte, 8)...)
	for _, v := range versions {
		msg = binary.LittleEndian.AppendUint16(msg, v)
	}
	return append(binary.BigEndian.AppendUint32(nil, uint32(len(msg))), msg...)
}

// smbSigning says whether a server insists on signing. known is false when it did not answer the question.
func smbSigning(reply []byte) (required, known bool) {
	const start = 4
	if len(reply) < start+64+4 || !bytes.HasPrefix(reply[start:], []byte("\xfeSMB")) || binary.LittleEndian.Uint32(reply[start+8:]) != 0 {
		return false, false
	}
	return reply[start+64+2]&2 != 0, true
}

// rdpHello asks Remote Desktop for an encrypted session without signing in first.
var rdpHello = []byte{3, 0, 0, 19, 14, 0xe0, 0, 0, 0, 0, 0, 1, 0, 8, 0, 1, 0, 0, 0}

// rdpNeedsSignIn reports whether Remote Desktop refused, because people have to sign in before it shows them anything.
func rdpNeedsSignIn(reply []byte) (needed, known bool) {
	if len(reply) < 7 || reply[0] != 3 || reply[5] != 0xd0 {
		return false, false
	}
	const failure, signInRequired = 3, 5
	return len(reply) >= 19 && reply[11] == failure && binary.LittleEndian.Uint32(reply[15:]) == signInRequired, true
}

// closerLook finds settings of file sharing and Remote Desktop that let an attacker move between machines.
func closerLook(ctx context.Context, t target, port int, it about, timeout time.Duration) []store.ScanFinding {
	var found []store.ScanFinding
	switch port {
	case 445:
		if smb1IsOn(ask(ctx, t, port, timeout, smb1Hello)) {
			found = append(found, it.found("high", "File sharing accepts SMBv1", "This version has no protection against tampering. The WannaCry and NotPetya ransomware spread through it.",
				t.address(port)+" agreed to use SMBv1", "Turn SMBv1 off. If something old needs it, move that to a separate network."))
		}
		if required, known := smbSigning(ask(ctx, t, port, timeout, smb2Hello())); known && !required {
			found = append(found, it.found("medium", "File sharing does not require signing", "An attacker on the network can pass somebody else's sign-in on to this machine, and get in as them.",
				t.address(port)+" said that signing is optional", "Require SMB signing. On Windows, use an Intune security baseline or Group Policy."))
		}
	case 3389:
		if needed, known := rdpNeedsSignIn(ask(ctx, t, port, timeout, rdpHello)); known && !needed {
			found = append(found, it.found("medium", "Remote Desktop opens before anybody signs in", "Anyone on the network can reach the sign-in screen, and use a flaw in Remote Desktop without a password.",
				t.address(port)+" accepted a session without Network Level Authentication", "Require Network Level Authentication."))
		}
	}
	return found
}
