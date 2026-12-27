package cloud

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Atlassian is the name of Jira and Confluence in results.
const Atlassian = "atlassian"

// Numbat asks Jira and Confluence without signing in, and reports what it gets. That is what anybody on the internet gets. Jira
// says which questions it answers that way: https://developer.atlassian.com/cloud/jira/platform/rest/v3/
var (
	jiraProjects = Check{ID: "AT-JIRA-PROJECTS", Service: Atlassian, Area: "Jira", Severity: "critical", Title: "Jira projects are only for people who sign in", Problem: "Anyone can read Jira projects",
		Why: "Work items hold names, plans and often passwords. Search engines can find the public ones.",
		Fix: "In the permission scheme of the project, take Public out of Browse projects. For the whole site, turn off public access under Global permissions.", Learn: "https://support.atlassian.com/jira-cloud-administration/docs/manage-project-permissions/"}
	jiraFilters = Check{ID: "AT-JIRA-FILTERS", Service: Atlassian, Area: "Jira", Severity: "high", Title: "Saved searches are only shared with people who sign in", Problem: "Anyone can see saved searches in Jira",
		Why: "A saved search shows how your projects are called, who made it, and what you look for.",
		Fix: "Open each filter and change who it is shared with.", Learn: "https://support.atlassian.com/jira-software-cloud/docs/save-your-search-as-a-filter/"}
	jiraDashboards = Check{ID: "AT-JIRA-DASHBOARDS", Service: Atlassian, Area: "Jira", Severity: "high", Title: "Dashboards are only shared with people who sign in", Problem: "Anyone can open dashboards in Jira",
		Why: "A dashboard shows its owner, and whatever its parts show to everybody.",
		Fix: "Open each dashboard and change who it is shared with.", Learn: "https://support.atlassian.com/jira-software-cloud/docs/create-and-edit-dashboards/"}
	jiraPeople = Check{ID: "AT-JIRA-PEOPLE", Service: Atlassian, Area: "Jira", Severity: "high", Title: "Only people who sign in can look up your staff", Problem: "Anyone can look up your staff in Jira",
		Why: "A list of names and email addresses is where a phishing attack starts.",
		Fix: "Under Global permissions, take Public out of Browse users and groups.", Learn: "https://support.atlassian.com/jira-cloud-administration/docs/manage-global-permissions/"}
	jiraWrite = Check{ID: "AT-JIRA-WRITE", Service: Atlassian, Area: "Jira", Severity: "high", Title: "Only people who sign in can write in Jira", Problem: "Anyone can write in Jira",
		Why: "Strangers can fill a project with spam, or leave a link that your own people trust.",
		Fix: "In the permission scheme of the project, take Public out of Create work items. Use a customer portal or a form for requests from outside.", Learn: "https://support.atlassian.com/jira-cloud-administration/docs/manage-project-permissions/"}
	confluenceSpaces = Check{ID: "AT-CONFLUENCE-SPACES", Service: Atlassian, Area: "Confluence", Severity: "critical", Title: "Confluence spaces are only for people who sign in", Problem: "Anyone can read Confluence spaces",
		Why: "Pages hold procedures, network plans and often passwords. Search engines can find the public ones.",
		Fix: "In the settings of the space, turn off anonymous access. For the whole site, do that under Global permissions.", Learn: "https://support.atlassian.com/confluence-cloud/docs/make-a-space-public/"}
)

// AtlassianConfig is the address of a site, such as https://agency.atlassian.net. There is no sign-in.
type AtlassianConfig struct{ Site string }

// ParseAtlassianSite checks what somebody has set.
func ParseAtlassianSite(site string) (AtlassianConfig, error) {
	site = strings.TrimSpace(site)
	if site == "" {
		return AtlassianConfig{}, nil
	}
	if !strings.Contains(site, "://") {
		site = "https://" + site
	}
	u, err := url.Parse(site)
	if err != nil || u.Scheme != "https" || !strings.Contains(u.Hostname(), ".") || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
		return AtlassianConfig{}, errors.New("write only the address of the site, such as https://agency.atlassian.net")
	}
	return AtlassianConfig{Site: "https://" + u.Host}, nil
}

// exposed is the result of asking for something as a stranger.
func exposed(c Check, err error, list []Resource, total int, nothing string) Finding {
	f := Finding{Check: c, Wrong: []Resource{}, Unsure: []Resource{}, Status: Pass, Found: nothing}
	switch {
	case err != nil:
		f.Status, f.Found = NotKnown, fmt.Sprintf("Numbat could not ask: %v.", err)
	case total > 0 || len(list) > 0:
		f.WrongTotal = max(total, len(list))
		f.Status, f.Wrong = Fail, append(f.Wrong, list[:min(maxListed, len(list))]...)
		f.Found = "Numbat could read " + map[bool]string{true: "it", false: fmt.Sprintf("%d of them", f.WrongTotal)}[f.WrongTotal == 1] + " without signing in."
	}
	return f
}

// jiraPage is one page of a list.
type jiraPage struct {
	Total  int `json:"total"`
	Values []struct {
		ID     string `json:"id"`
		Key    string `json:"key"`
		Name   string `json:"name"`
		System bool   `json:"systemDashboard"`
		Owner  struct {
			Name string `json:"displayName"`
		} `json:"owner"`
	} `json:"values"`
}

func readAtlassian(ctx context.Context, client *http.Client, site string, now time.Time) (*Snapshot, error) {
	ask := func(path string, into any) error { return call(ctx, client, http.MethodGet, site+path, nil, nil, into) }

	// Every site answers this. Without it, an address with a mistake in it would have nothing open either.
	var server struct {
		Title   string `json:"serverTitle"`
		BaseURL string `json:"baseUrl"`
	}
	if err := ask("/rest/api/3/serverInfo", &server); err != nil || server.BaseURL == "" {
		return nil, fmt.Errorf("there is no Jira at %s: %w", site, cmp.Or(err, errors.New("it answered with something else")))
	}

	list := func(path string) ([]Resource, int, error) {
		var page jiraPage
		if err := ask(path, &page); err != nil {
			// Jira documents this answer for when it found none. Any other refusal can come from something in between.
			var no *refusal
			if errors.As(err, &no) && no.status == http.StatusNotFound {
				return nil, 0, nil
			}
			return nil, 0, err
		}
		var out []Resource
		own := 0
		for _, v := range page.Values {
			if v.System {
				own++ // every site has this one, with nothing of yours in it
				continue
			}
			r := Resource{ID: v.ID, Name: v.Name, Where: v.Key}
			if v.Owner.Name != "" {
				r.Note = "It belongs to " + v.Owner.Name
			}
			out = append(out, r)
		}
		return out, max(0, page.Total-own), nil
	}
	snap := &Snapshot{Service: Atlassian, Mode: "live", SyncedAt: now.UTC(), Scope: []string{strings.TrimPrefix(site, "https://")}, Advice: []Advice{}}
	const nothing = "Numbat asked without signing in, and got nothing."
	for _, q := range []struct {
		check Check
		path  string
	}{
		{jiraProjects, "/rest/api/3/project/search?maxResults=50"},
		{jiraFilters, "/rest/api/3/filter/search?maxResults=50&expand=owner"},
		{jiraDashboards, "/rest/api/3/dashboard/search?maxResults=50"},
	} {
		found, total, err := list(q.path)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		snap.Findings = append(snap.Findings, exposed(q.check, err, found, total, nothing))
	}
	snap.Findings = append(snap.Findings, strangers(ask)...)
	snap.Findings = append(snap.Findings, confluence(ask, site))
	return snap, ctx.Err()
}

// strangers asks Jira what somebody may do who has not signed in.
func strangers(ask func(string, any) error) []Finding {
	var may struct {
		Permissions map[string]struct {
			Name string `json:"name"`
			Have bool   `json:"havePermission"`
		} `json:"permissions"`
	}
	err := ask("/rest/api/3/mypermissions?permissions=USER_PICKER,CREATE_ISSUES", &may)
	look := func(c Check, key string) Finding {
		f := Finding{Check: c, Wrong: []Resource{}, Unsure: []Resource{}, Status: Pass, Found: "Jira says that strangers may not."}
		p, says := may.Permissions[key]
		switch {
		case err != nil:
			f.Status, f.Found = NotKnown, fmt.Sprintf("Numbat could not ask: %v.", err)
		case !says:
			f.Status, f.Found = NotKnown, "Jira did not say."
		case p.Have:
			f.Status, f.Found = Fail, "Jira says that strangers may."
			f.Wrong, f.WrongTotal = []Resource{{ID: key, Name: cmp.Or(p.Name, key), Where: "Public"}}, 1
		}
		return f
	}
	write := look(jiraWrite, "CREATE_ISSUES")
	if write.Status == Fail {
		// Jira does not say where, and a public form for customers is meant to work like this.
		write.Status, write.Found = NotKnown, "Jira says that strangers may, in at least one project. That is right for a customer portal that everybody can use, and for nothing else."
		write.Unsure, write.UnsureTotal, write.Wrong, write.WrongTotal = write.Wrong, 1, []Resource{}, 0
	}
	return []Finding{look(jiraPeople, "USER_PICKER"), write}
}

// confluence asks for the spaces that a stranger can see. A list is proof. A refusal is not, because Atlassian does not say
// that this question is answered without a sign-in when there are public spaces.
func confluence(ask func(string, any) error, site string) Finding {
	var out []Resource
	for _, status := range []string{"current", "archived"} { // people can still read an archived one
		for path := "/wiki/api/v2/spaces?limit=250&status=" + status; path != ""; {
			var page struct {
				Results []struct {
					ID   string `json:"id"`
					Key  string `json:"key"`
					Name string `json:"name"`
				} `json:"results"`
				Links struct {
					Next string `json:"next"`
				} `json:"_links"`
			}
			err := ask(path, &page)
			var no *refusal
			if errors.As(err, &no) && len(out) == 0 {
				f := exposed(confluenceSpaces, nil, nil, 0, "")
				switch no.status {
				case http.StatusNotFound:
					f.Status, f.Found = Nothing, "There is no Confluence at this address."
					return f
				case http.StatusUnauthorized, http.StatusForbidden:
					f.Status = NotKnown
					f.Found = fmt.Sprintf("Confluence asked for a sign-in, which does not prove that no space is public. Open %s/wiki/spaces in a private window to be sure.", site)
					return f
				}
			}
			if err != nil {
				return partly(exposed(confluenceSpaces, nil, out, len(out), ""), err)
			}
			for _, s := range page.Results {
				r := Resource{ID: s.ID, Name: s.Name, Where: s.Key}
				if status == "archived" {
					r.Note = "It is archived, and can still be read"
				}
				out = append(out, r)
			}
			path = ""
			if next := page.Links.Next; strings.HasPrefix(next, "/wiki/api/v2/spaces?") && len(page.Results) > 0 && len(out) < 10_000 {
				path = next
			}
		}
	}
	return exposed(confluenceSpaces, nil, out, len(out), "Numbat asked without signing in, and no space was listed.")
}
