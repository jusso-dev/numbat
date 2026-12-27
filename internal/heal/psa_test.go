package heal

import (
	"net/http"
	"strings"
	"testing"

	"github.com/jusso-dev/numbat/internal/deliver"
	"github.com/jusso-dev/numbat/internal/store"
)

func TestTicketNumbersComeFromTheTicketingSystem(t *testing.T) {
	for _, c := range []struct{ provider, answer, want string }{
		{"jira", `{"id":"1","key":"SEC-42"}`, "SEC-42"},
		{"servicenow", `{"result":{"number":"INC0010023","sys_id":"x"}}`, "INC0010023"},
		{"zendesk", `{"ticket":{"id":35436}}`, "35436"},
		{"webhook", `{"key":"not a ticket"}`, ""},
		{"jira", `<html>signed out</html>`, ""},
	} {
		if got := ticketNumber(c.provider, []byte(c.answer)); got != c.want {
			t.Errorf("%s: got %q, want %q", c.provider, got, c.want)
		}
	}
}

func TestTicketAddressesAndCredentials(t *testing.T) {
	p := NewPSAClient(nil, deliver.New(&http.Transport{}, false))
	for _, c := range []struct{ provider, address, want string }{
		{"jira", "https://agency.atlassian.net", "https://agency.atlassian.net/rest/api/2/issue"},
		{"servicenow", " https://agency.service-now.com/ ", "https://agency.service-now.com/api/now/table/incident"},
		{"servicenow", "https://itsm.agency.internal/api/now/table/sn_si_incident", "https://itsm.agency.internal/api/now/table/sn_si_incident"},
		{"webhook", "https://hooks.example/x", "https://hooks.example/x"},
		{"jira", "http://agency.atlassian.net", ""},
	} {
		if got, err := p.TicketURL(c.provider, c.address); got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("%s %s: got %q, %v", c.provider, c.address, got, err)
		}
	}
	if got := credentials(store.PSAConfig{User: "a@b", Secret: "t"}).Get("Authorization"); got != "Basic YUBiOnQ=" {
		t.Errorf("got %q", got)
	}
	if got := credentials(store.PSAConfig{Secret: "t"}).Get("Authorization"); got != "Bearer t" {
		t.Errorf("got %q", got)
	}
	if len(credentials(store.PSAConfig{User: "a"})) != 0 {
		t.Error("sent a user name without a secret")
	}
}

func TestTicketTitlesFitTheirSystem(t *testing.T) {
	for title, want := range map[string]int{"Turn off\r\nSMBv1": len("Turn off SMBv1"), strings.Repeat("é", 400): 250, strings.Repeat("é", 250): 250} {
		ticket := newTicket(store.PSAConfig{Provider: "jira", ProjectKey: "SEC"}, title, "s", nil, nil)
		got := ticket.Payload["fields"].(map[string]any)["summary"].(string)
		if n := len([]rune(got)); n != want || strings.ContainsAny(got, "\r\n") || got != ticket.Title {
			t.Errorf("%d characters, want %d: %q", n, want, got)
		}
	}
}
