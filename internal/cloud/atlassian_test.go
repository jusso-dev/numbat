package cloud

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// site answers like a Jira and Confluence site does to somebody who has not signed in.
func site(t *testing.T, answers map[string]string) string {
	t.Helper()
	retryAfter = time.Millisecond
	base := map[string]string{
		"/rest/api/3/serverInfo":       `{"baseUrl":"https://agency.atlassian.net","serverTitle":"Jira"}`,
		"/rest/api/3/project/search":   `{"total":0,"values":[]}`,
		"/rest/api/3/filter/search":    `{"total":0,"values":[]}`,
		"/rest/api/3/dashboard/search": `{"total":1,"values":[{"id":"10000","name":"Default dashboard","systemDashboard":true}]}`,
		"/rest/api/3/mypermissions":    `{"permissions":{"USER_PICKER":{"havePermission":false},"CREATE_ISSUES":{"havePermission":false},"ADD_COMMENTS":{"havePermission":false}}}`,
		"/wiki/api/v2/spaces":          `{"results":[]}`,
		"/wiki/api/v2/spaces?cursor=2": `{"results":[{"id":"9","key":"X","name":"The last one"}]}`,
	}
	for k, v := range answers {
		base[k] = v
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "" || len(r.Cookies()) > 0 {
			t.Errorf("a stranger only reads, and has no sign-in: %s %s", r.Method, r.URL)
		}
		answer, ok := base[r.URL.Path]
		for _, k := range []string{"status=" + r.URL.Query().Get("status"), "cursor=" + r.URL.Query().Get("cursor")} {
			if a, special := base[r.URL.Path+"?"+k]; special && !strings.HasSuffix(k, "=") {
				answer = a
			}
		}
		var status int
		if _, err := fmt.Sscanf(answer, "%d", &status); err == nil {
			w.WriteHeader(status)
			return
		}
		if !ok {
			t.Errorf("it asked for %s", r.URL)
		}
		_, _ = fmt.Fprint(w, answer)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestJiraIsAskedAsAStranger(t *testing.T) {
	may := func(key string) string {
		return `{"permissions":{"` + key + `":{"name":"Something","havePermission":true}}}`
	}
	for name, c := range map[string]struct{ path, answer, check, want, says string }{
		"nothing is open":          {"", "", jiraProjects.ID, Pass, "got nothing"},
		"a public project":         {"/rest/api/3/project/search", `{"total":70,"values":[{"id":"1","key":"HR","name":"People"}]}`, jiraProjects.ID, Fail, "70 of them"},
		"no project was found":     {"/rest/api/3/project/search", "404", jiraProjects.ID, Pass, "got nothing"},
		"it asks for a sign-in":    {"/rest/api/3/project/search", "401", jiraProjects.ID, NotKnown, "could not ask"},
		"something is in between":  {"/rest/api/3/filter/search", "403", jiraFilters.ID, NotKnown, "could not ask"},
		"and nobody knows":         {"/rest/api/3/mypermissions", "403", jiraPeople.ID, NotKnown, "could not ask"},
		"it is broken":             {"/rest/api/3/project/search", "500", jiraProjects.ID, NotKnown, "could not ask"},
		"a public search":          {"/rest/api/3/filter/search", `{"total":1,"values":[{"id":"9","name":"Incidents","owner":{"displayName":"Sam"}}]}`, jiraFilters.ID, Fail, "read it without"},
		"the dashboard of Jira":    {"", "", jiraDashboards.ID, Pass, "got nothing"},
		"a dashboard of your own":  {"/rest/api/3/dashboard/search", `{"total":2,"values":[{"id":"1","systemDashboard":true},{"id":"2","name":"Security"}]}`, jiraDashboards.ID, Fail, "read it without"},
		"strangers find people":    {"/rest/api/3/mypermissions", may("USER_PICKER"), jiraPeople.ID, Fail, "strangers may"},
		"strangers write":          {"/rest/api/3/mypermissions", may("CREATE_ISSUES"), jiraWrite.ID, NotKnown, "customer portal"},
		"strangers only write":     {"/rest/api/3/mypermissions", `{"permissions":{"USER_PICKER":{"havePermission":false},"CREATE_ISSUES":{"havePermission":true}}}`, jiraPeople.ID, Pass, "may not"},
		"it says nothing about it": {"/rest/api/3/mypermissions", `{}`, jiraPeople.ID, NotKnown, "did not say"},
		"public spaces":            {"/wiki/api/v2/spaces?status=current", `{"results":[{"id":"5","key":"IT","name":"Runbooks"},{"id":"6","key":"HR","name":"People"}]}`, confluenceSpaces.ID, Fail, "2 of them"},
		"an archived one":          {"/wiki/api/v2/spaces?status=archived", `{"results":[{"id":"5","key":"OLD","name":"Old runbooks"}]}`, confluenceSpaces.ID, Fail, "read it without"},
		"more than one page":       {"/wiki/api/v2/spaces?status=current", `{"results":[{"id":"5","key":"IT","name":"Runbooks"}],"_links":{"next":"/wiki/api/v2/spaces?limit=250&status=current&cursor=2"}}`, confluenceSpaces.ID, Fail, "2 of them"},
		"no public spaces":         {"/wiki/api/v2/spaces", `{"results":[]}`, confluenceSpaces.ID, Pass, "no space was listed"},
		"Confluence refuses":       {"/wiki/api/v2/spaces", "401", confluenceSpaces.ID, NotKnown, "does not prove"},
		"there is no Confluence":   {"/wiki/api/v2/spaces", "404", confluenceSpaces.ID, Nothing, "no Confluence"},
	} {
		snap, err := readAtlassian(t.Context(), http.DefaultClient, site(t, map[string]string{c.path: c.answer}), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if got := result(t, snap, c.check); got.Status != c.want || !strings.Contains(got.Found, c.says) {
			t.Errorf("%s: %s, %q", name, got.Status, got.Found)
		}
	}
}

// Nothing is open on a site that does not exist.
func TestAnAddressWithAMistakeIsNotSafe(t *testing.T) {
	for _, answer := range []string{"404", `{"error":"something else"}`} {
		if _, err := readAtlassian(t.Context(), http.DefaultClient, site(t, map[string]string{"/rest/api/3/serverInfo": answer}), time.Now()); err == nil || !strings.Contains(err.Error(), "there is no Jira at") {
			t.Errorf("%s: %v", answer, err)
		}
	}
	for in, want := range map[string]string{
		"": "", "agency.atlassian.net": "https://agency.atlassian.net", " https://agency.atlassian.net/ ": "https://agency.atlassian.net",
		"http://agency.atlassian.net": "error", "https://me:secret@agency.atlassian.net": "error", "https://agency.atlassian.net/wiki": "error", "https://": "error",
	} {
		got, err := ParseAtlassianSite(in)
		if (err != nil) != (want == "error") || err == nil && got.Site != want {
			t.Errorf("%q: %q, %v", in, got.Site, err)
		}
	}
}
