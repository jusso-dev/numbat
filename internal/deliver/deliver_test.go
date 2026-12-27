package deliver

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestOutcomes(t *testing.T) {
	status := http.StatusOK
	var got *http.Request
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got = r
		w.Header().Set("Location", "http://"+r.Host+"/elsewhere")
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"key":"SEC-1"}`))
	}))
	defer srv.Close()
	c := New(&http.Transport{}, true)
	secret := srv.URL + "/hook?sig=very-secret"
	post := func(attempt int) Outcome {
		return c.Post(context.Background(), secret, http.Header{"Authorization": {"Basic x"}}, []byte("{}"), attempt)
	}
	for _, step := range []struct {
		status, attempt int
		want            string
	}{
		{200, 1, Delivered}, {202, 1, Delivered}, {500, 1, Waiting}, {429, 3, Waiting}, {503, 8, Failed},
		{401, 1, Failed}, {404, 1, Failed}, {302, 1, Failed},
	} {
		status = step.status
		o := post(step.attempt)
		if o.Status != step.want || (o.Status == Waiting) == o.RetryAt.IsZero() || (o.Status != Delivered) == (o.Error == "") {
			t.Errorf("HTTP %d on attempt %d: %+v", step.status, step.attempt, o)
		}
		if got.URL.Path != "/hook" {
			t.Errorf("followed a redirect to %s with the credentials", got.URL.Path)
		}
	}
	srv.Close()
	if o := post(1); o.Status != Waiting || strings.Contains(o.Error, "very-secret") {
		t.Errorf("an unreachable system should be tried again, without repeating its address: %+v", o)
	}
	c.SetSample(true)
	if o := post(1); o.Status != NotSent {
		t.Errorf("the sample estate sent something: %+v", o)
	}
}

func TestAddressesNumbatWillNotUse(t *testing.T) {
	strict := New(nil, false)
	for address, ok := range map[string]bool{
		"https://example.webhook.office.com/x": true, "https://itsm.agency.internal/api": true,
		"http://example.test/x": false, "ftp://example.test": false, "example.test": false, "https://": false, "https://user:pw@example.test/": false,
	} {
		if err := strict.CheckURL(address); (err == nil) != ok {
			t.Errorf("%s: %v", address, err)
		}
	}
	if o := New(&http.Transport{}, true).Post(context.Background(), "http://169.254.169.254/metadata/identity", nil, nil, 1); o.Status == Delivered || !strings.Contains(o.Error, "not an address") {
		t.Errorf("reached the cloud credential service: %+v", o)
	}
	if got := Mask("https://prod-1.logic.azure.com/workflows/abc?sig=secret"); got != "https://prod-1.logic.azure.com/..." {
		t.Errorf("got %s", got)
	}
}

func TestTheReasonForARefusalIsRepeated(t *testing.T) {
	for _, c := range []struct{ kind, body, want string }{
		{"application/json; charset=UTF-8", "{\n \"errors\": {\"issuetype\": \"The issue type is not valid\"}}", `(HTTP 400): { "errors": {"issuetype": "The issue type is not valid"}}`},
		{"application/problem+json", `{"title":"No"}`, `(HTTP 400): {"title":"No"}`},
		{"text/html", "<html>a page</html>", "(HTTP 400)"},
		{"application/json", "", "(HTTP 400)"},
		{"text/plain", strings.Repeat("é", 400), "(HTTP 400): " + strings.Repeat("é", 300) + "…"},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", c.kind)
			w.WriteHeader(http.StatusBadRequest)
			_, _ = w.Write([]byte(c.body))
		}))
		o := New(&http.Transport{}, true).Post(t.Context(), srv.URL, nil, []byte("{}"), 1)
		srv.Close()
		if o.Status != Failed || o.Error != "the other system refused the message "+c.want {
			t.Errorf("%s: %q", c.kind, o.Error)
		}
	}
}
