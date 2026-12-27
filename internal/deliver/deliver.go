// Package deliver sends alerts and tickets to the systems an administrator has set up, and decides when to
// try again.
package deliver

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"syscall"
	"time"
)

// Where a message is up to.
const (
	Waiting   = "waiting" // not accepted yet, and will be tried again
	Delivered = "delivered"
	Failed    = "failed"   // refused, or given up on
	NotSent   = "not_sent" // the sample estate sends nothing
)

// retryAfter is how long to wait after each failed attempt. The last attempt is about a day after the first.
var retryAfter = []time.Duration{time.Minute, 5 * time.Minute, 15 * time.Minute, time.Hour, 3 * time.Hour, 6 * time.Hour, 12 * time.Hour}

// Outcome is the result of one attempt.
type Outcome struct {
	Status    string
	Error     string
	RetryAt   time.Time // set while waiting
	Reference []byte    // what the other system answered
}

// Client sends messages.
type Client struct {
	http      *http.Client
	allowHTTP bool
	sample    bool
}

// New makes a Client. transport is optional, and allowHTTP permits addresses without TLS.
func New(transport *http.Transport, allowHTTP bool) *Client {
	if transport == nil {
		transport = http.DefaultTransport.(*http.Transport).Clone()
	}
	transport.DialContext = (&net.Dialer{Timeout: 10 * time.Second, Control: refuseLinkLocal}).DialContext
	return &Client{
		allowHTTP: allowHTTP,
		http: &http.Client{
			Timeout: 20 * time.Second, Transport: transport,
			// Following a redirect could hand the credentials to another system.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}
}

// SetSample stops anything being sent, for the sample estate.
func (c *Client) SetSample(on bool) { c.sample = on }

// refuseLinkLocal blocks the addresses that cloud platforms use to hand out credentials.
func refuseLinkLocal(_, address string, _ syscall.RawConn) error {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip == nil || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return fmt.Errorf("%s is not an address Numbat will send to", host)
	}
	return nil
}

// CheckURL reports whether an address can be used, in words for the person who entered it.
func (c *Client) CheckURL(raw string) error {
	u, err := url.Parse(strings.TrimSpace(raw))
	switch {
	case err != nil || u.Hostname() == "":
		return errors.New("enter a full address, starting with https://")
	case u.Scheme == "http" && c.allowHTTP:
	case u.Scheme != "https":
		return errors.New("the address must start with https://")
	}
	if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLinkLocalUnicast() {
		return fmt.Errorf("%s is not an address Numbat will send to", ip)
	}
	if u.User != nil {
		return errors.New("put the user name and password in their own fields, not in the address")
	}
	return nil
}

// Post sends one message. attempt counts from 1.
func (c *Client) Post(ctx context.Context, address string, header http.Header, body []byte, attempt int) Outcome {
	if c.sample {
		return Outcome{Status: NotSent}
	}
	if err := c.CheckURL(address); err != nil {
		return Outcome{Status: Failed, Error: err.Error()}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, address, bytes.NewReader(body))
	if err != nil {
		return Outcome{Status: Failed, Error: "the address is not valid"}
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Numbat")
	resp, err := c.http.Do(req)
	if err != nil {
		// The address can contain a secret, and Go includes it in these errors.
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return again(attempt, "could not connect: "+err.Error())
	}
	defer resp.Body.Close()
	answer, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	switch code := resp.StatusCode; {
	case code >= 200 && code < 300:
		return Outcome{Status: Delivered, Reference: answer}
	case code == http.StatusRequestTimeout || code == http.StatusTooManyRequests || code >= 500:
		return again(attempt, fmt.Sprintf("the other system answered HTTP %d", code))
	case code == http.StatusUnauthorized || code == http.StatusForbidden:
		return Outcome{Status: Failed, Error: fmt.Sprintf("the other system refused the credentials (HTTP %d)", code)}
	default:
		return Outcome{Status: Failed, Error: fmt.Sprintf("the other system refused the message (HTTP %d)", code) + reason(resp.Header.Get("Content-Type"), answer)}
	}
}

// reason repeats what the other system says is wrong, such as a field that it does not know. A web page is no use here.
func reason(contentType string, answer []byte) string {
	kind, _, _ := mime.ParseMediaType(contentType)
	if kind != "application/json" && kind != "text/plain" && !strings.HasSuffix(kind, "+json") {
		return ""
	}
	said := []rune(strings.Join(strings.Fields(strings.ToValidUTF8(string(answer), "")), " "))
	switch {
	case len(said) == 0 || string(said) == "{}":
		return ""
	case len(said) > 300:
		said = append(said[:300:300], '…')
	}
	return ": " + string(said)
}

func again(attempt int, why string) Outcome {
	if attempt > len(retryAfter) {
		return Outcome{Status: Failed, Error: why + ", after a day of trying"}
	}
	return Outcome{Status: Waiting, Error: why, RetryAt: time.Now().Add(retryAfter[max(attempt, 1)-1])}
}

// Mask shows enough of an address to recognise it. Webhook addresses often contain a secret.
func Mask(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	if u.Path == "" && u.RawQuery == "" {
		return u.Scheme + "://" + u.Host
	}
	return u.Scheme + "://" + u.Host + "/..."
}

// Loop runs the given jobs every 30 seconds, and as soon as wake receives something.
func Loop(ctx context.Context, wake <-chan struct{}, jobs ...func(context.Context) error) {
	tick := time.NewTicker(30 * time.Second)
	defer tick.Stop()
	for {
		for _, job := range jobs {
			_ = job(ctx)
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		case <-wake:
		}
	}
}
