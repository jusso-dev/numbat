package cloud

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// DevOps is the name of Azure DevOps in results.
const DevOps = "azure_devops"

// The settings and their meaning are from Microsoft's reference, such as
// https://learn.microsoft.com/rest/api/azure/devops/build/general-settings/get.
var (
	devopsPublic = Check{ID: "DO-PROJECT-PUBLIC", Service: DevOps, Area: "Projects", Severity: "critical", Title: "Projects are only for people who sign in", Problem: "Anyone can read a project",
		Why: "Its code, work items and build results are on the internet, with whatever somebody left in them.",
		Fix: "In the project, under Project settings, Overview, change the visibility to private.", Learn: "https://learn.microsoft.com/azure/devops/organizations/projects/make-project-public"}
	devopsReview = Check{ID: "DO-REPO-REVIEW", Service: DevOps, Area: "Code", Severity: "high", Title: "Somebody else approves every change to the main branch", Problem: "One person can change the main branch alone",
		Why: "One stolen account is then enough to put an attacker's code into what you run.",
		Fix: "In the branch policies of the default branch, require at least one reviewer, and do not let people approve their own changes.", Learn: "https://learn.microsoft.com/azure/devops/repos/git/branch-policies#require-a-minimum-number-of-reviewers"}
	devopsConnections = Check{ID: "DO-CONNECTION-OPEN", Service: DevOps, Area: "Connections", Severity: "high", Title: "A pipeline has to be allowed to use a service connection", Problem: "Any pipeline can use a service connection",
		Why: "Whoever can add a pipeline can then reach whatever the connection opens, such as your Azure subscription.",
		Fix: "In the service connection, under Security, restrict the permission. Then allow the pipelines that need it.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/library/service-endpoints"}
	devopsSecrets = Check{ID: "DO-CONNECTION-SECRET", Service: DevOps, Area: "Connections", Severity: "medium", Title: "Connections to Azure have no stored secret", Problem: "Connections to Azure use a stored secret",
		Why: "A secret can be copied and used from anywhere until it expires. Workload identity federation has none.",
		Fix: "In the service connection, choose Convert to use workload identity federation.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/library/connect-to-azure"}
	devopsOpenSecrets = Check{ID: "DO-VARIABLES-SECRET", Service: DevOps, Area: "Pipelines", Severity: "high", Title: "Passwords in variable groups are kept secret", Problem: "A variable group shows what looks like a password",
		Why: "Everybody who can see the group can read the value, and it ends up in build logs.",
		Fix: "Change the value where it is used, because people have seen it. Then keep the new one in Key Vault, or lock the variable.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/process/set-secret-variables"}
	devopsForks = Check{ID: "DO-PIPELINE-FORKS", Service: DevOps, Area: "Pipelines", Severity: "high", Title: "Builds of forks get no secrets", Problem: "Builds of forks can get your secrets",
		Why: "Somebody can fork the repository, change the build, and have it send your secrets to them.",
		Fix: "Under Project settings, Pipelines, Settings, limit building pull requests from forked repositories, and do not make secrets available to them.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/security/misc#dont-provide-secrets-to-fork-builds"}
	devopsScope = Check{ID: "DO-PIPELINE-SCOPE", Service: DevOps, Area: "Pipelines", Severity: "medium", Title: "Pipelines only reach their own project and repositories", Problem: "Pipelines reach more than their own project",
		Why: "A pipeline that somebody has taken over can then read and change the code of other teams.",
		Fix: "Under Project settings, Pipelines, Settings, turn on the limits for the job authorization scope, and protect access to repositories in YAML pipelines.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/process/access-tokens"}
	devopsInputs = Check{ID: "DO-PIPELINE-INPUTS", Service: DevOps, Area: "Pipelines", Severity: "medium", Title: "People cannot slip commands into a pipeline", Problem: "People can slip commands into a pipeline",
		Why: "Somebody who may only start a pipeline can then run what they like in it, with all of its rights.",
		Fix: "Under Project settings, Pipelines, Settings, limit variables that can be set at queue time, and turn on shell tasks arguments validation.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/security/inputs"}
)

// reviewersPolicy is the kind of branch policy that asks for a number of reviewers. It is the same in every organisation.
const reviewersPolicy = "fa4e907d-c16b-4a4c-9dfa-4906e5d171dd"

// DevOpsConfig is an organisation in Azure DevOps. Numbat signs in to it with the same app as to Azure.
type DevOpsConfig struct {
	Organisation string
	App          AzureConfig
	// BaseURL is only for tests.
	BaseURL string
}

func (c DevOpsConfig) connected() bool { return c.Organisation != "" && c.App.configured() }

type devopsProject struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	State      string `json:"state"`
	Visibility string `json:"visibility"`
}

type devopsSettings struct {
	project        string
	JobScope       *bool `json:"enforceJobAuthScope"`
	ReleaseScope   *bool `json:"enforceJobAuthScopeForReleases"`
	RepoScope      *bool `json:"enforceReferencedRepoScopedToken"`
	SettableVars   *bool `json:"enforceSettableVar"`
	CleanArguments *bool `json:"enableShellTasksArgsSanitizing"`
	Forks          *bool `json:"buildsEnabledForForks"`
	NoForkSecrets  *bool `json:"enforceNoAccessToSecretsFromForks"`
}

type devopsConnection struct {
	project, projectID string
	open               *bool  // nil if nobody may say
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Type               string `json:"type"`
	Authorization      struct {
		Scheme string `json:"scheme"`
	} `json:"authorization"`
}

type devopsRepository struct {
	project   string
	protected bool
	ID        string `json:"id"`
	Name      string `json:"name"`
	Default   string `json:"defaultBranch"`
	Disabled  bool   `json:"isDisabled"`
}

type devopsVariables struct {
	project   string
	ID        int    `json:"id"`
	Name      string `json:"name"`
	Variables map[string]struct {
		Value  json.RawMessage `json:"value"`
		Secret bool            `json:"isSecret"`
	} `json:"variables"`
}

type devopsPolicy struct {
	Enabled  bool `json:"isEnabled"`
	Blocking bool `json:"isBlocking"`
	Deleted  bool `json:"isDeleted"`
	Type     struct {
		ID string `json:"id"`
	} `json:"type"`
	Settings struct {
		Approvers int  `json:"minimumApproverCount"`
		OwnCounts bool `json:"creatorVoteCounts"`
		Scope     []struct {
			Ref        string  `json:"refName"`
			Match      string  `json:"matchKind"`
			Repository *string `json:"repositoryId"`
		} `json:"scope"`
	} `json:"settings"`
}

// protects reports whether a policy makes somebody else approve every change to the default branch of a repository.
func (p *devopsPolicy) protects(r *devopsRepository) bool {
	if !p.Enabled || !p.Blocking || p.Deleted || p.Type.ID != reviewersPolicy || p.Settings.Approvers < 1 || p.Settings.OwnCounts {
		return false
	}
	for _, s := range p.Settings.Scope {
		if s.Repository != nil && !strings.EqualFold(*s.Repository, r.ID) {
			continue
		}
		switch strings.ToLower(s.Match) {
		case "exact":
			if s.Ref == r.Default {
				return true
			}
		case "prefix":
			if strings.HasPrefix(r.Default, s.Ref) {
				return true
			}
		case "defaultbranch":
			return true
		}
	}
	return false
}

// secretName is what people call a variable that should be secret.
var secretName = regexp.MustCompile(`(?i)passw|pwd|secret|api[-_.]?key|access[-_.]?key|private[-_.]?key|connection[-_.]?string|\btoken\b|[-_.a-z]token$`)

func (v *devopsVariables) exposed() []string {
	var out []string
	for name, x := range v.Variables {
		value := strings.Trim(string(x.Value), `"`)
		// One that refers to another variable gives nothing away.
		if !x.Secret && value != "" && value != "null" && !strings.HasPrefix(value, "$(") && secretName.MatchString(name) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func readDevOps(ctx context.Context, client *http.Client, config DevOpsConfig, now time.Time) (*Snapshot, error) {
	// https://learn.microsoft.com/azure/devops/integrate/get-started/authentication/service-principal-managed-identity
	token, err := config.App.token(ctx, client, "https://app.vssps.visualstudio.com/.default")
	if err != nil {
		return nil, fmt.Errorf("signing in to Azure DevOps failed: %w", err)
	}
	base := cmp.Or(config.BaseURL, "https://dev.azure.com") + "/" + url.PathEscape(config.Organisation)
	ask := func(path string, into any) error {
		return call(ctx, client, http.MethodGet, base+path, map[string]string{"Authorization": "Bearer " + token}, nil, into)
	}
	var projects []devopsProject
	for skip := 0; ; {
		var page struct {
			Value []devopsProject `json:"value"`
		}
		if err := ask(fmt.Sprintf("/_apis/projects?$top=200&$skip=%d&api-version=7.1", skip), &page); err != nil {
			return nil, fmt.Errorf("the projects of %s could not be listed: %w", config.Organisation, err)
		}
		projects = append(projects, page.Value...)
		if skip += len(page.Value); len(page.Value) < 200 {
			break
		}
	}
	if len(projects) == 0 {
		return nil, errors.New("the app cannot see any project in " + config.Organisation + ". Add it to the organisation, with Basic access, as a Reader of each project")
	}
	slices.SortFunc(projects, func(a, b devopsProject) int { return cmp.Compare(a.Name, b.Name) })

	d := &devopsData{projects: projects, failed: map[string]error{}}
	snap := &Snapshot{Service: DevOps, Mode: "live", SyncedAt: now.UTC(), Scope: []string{config.Organisation}, Advice: []Advice{}, Unread: map[string]string{}}
	for _, p := range projects {
		in := "/" + url.PathEscape(p.ID) + "/_apis/"
		fail := func(what string, err error) {
			if err != nil {
				d.failed[what] = fmt.Errorf("in %s, %w", p.Name, err)
				snap.Unread[what] = d.failed[what].Error()
			}
		}
		settings := devopsSettings{project: p.Name}
		err := ask(in+"build/generalsettings?api-version=7.1", &settings)
		if fail("pipeline settings", err); err == nil {
			d.settings = append(d.settings, settings)
		}

		var connections struct {
			Value []devopsConnection `json:"value"`
		}
		fail("service connections", ask(in+"serviceendpoint/endpoints?api-version=7.1", &connections))
		for _, c := range connections.Value {
			c.project, c.projectID = p.Name, p.ID
			var may struct {
				All *struct {
					Authorized bool `json:"authorized"`
				} `json:"allPipelines"`
			}
			if err := ask(in+"pipelines/pipelinepermissions/endpoint/"+url.PathEscape(c.ID)+"?api-version=7.1-preview.1", &may); err == nil {
				open := may.All != nil && may.All.Authorized
				c.open = &open
			}
			d.connections = append(d.connections, c)
		}

		var groups struct {
			Value []devopsVariables `json:"value"`
		}
		fail("variable groups", ask(in+"distributedtask/variablegroups?api-version=7.1", &groups))
		for _, g := range groups.Value {
			g.project = p.Name
			d.variables = append(d.variables, g)
		}

		var repositories struct {
			Value []devopsRepository `json:"value"`
		}
		var policies struct {
			Value []devopsPolicy `json:"value"`
		}
		err = errors.Join(ask(in+"git/repositories?api-version=7.1", &repositories), ask(in+"policy/configurations?$top=1000&api-version=7.1", &policies))
		if fail("repositories", err); err == nil {
			for _, r := range repositories.Value {
				if r.Disabled || r.Default == "" {
					continue // nobody can change one that is off, and an empty one has no main branch
				}
				r.project = p.Name
				r.protected = slices.ContainsFunc(policies.Value, func(x devopsPolicy) bool { return x.protects(&r) })
				d.repositories = append(d.repositories, r)
			}
		}
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
	}
	snap.Findings = d.findings()
	return snap, nil
}

type devopsData struct {
	projects     []devopsProject
	settings     []devopsSettings
	connections  []devopsConnection
	variables    []devopsVariables
	repositories []devopsRepository
	failed       map[string]error
}

func (d *devopsData) findings() []Finding {
	settings := func(c Check, says func(devopsSettings) (bad, unknown []string)) Finding {
		return partly(judge(c, "project", "projects", d.settings, nil, func(s devopsSettings) (verdict, Resource) {
			bad, unknown := says(s)
			switch {
			case len(bad) > 0:
				return wrong, Resource{Name: s.project, Note: strings.Join(bad, ". ")}
			case len(unknown) > 0:
				return unsure, Resource{Name: s.project, Note: "It does not say about: " + strings.Join(unknown, ", ")}
			}
			return good, Resource{}
		}), d.failed["pipeline settings"])
	}
	// need collects the switches that should be on.
	need := func(on ...any) (bad, unknown []string) {
		for i := 0; i < len(on); i += 3 {
			switch v := on[i].(*bool); {
			case v == nil:
				unknown = append(unknown, on[i+1].(string))
			case !*v:
				bad = append(bad, on[i+2].(string))
			}
		}
		return bad, unknown
	}
	return []Finding{
		judge(devopsPublic, "project", "projects", d.projects, nil, func(p devopsProject) (verdict, Resource) {
			at := Resource{ID: p.ID, Name: p.Name}
			switch strings.ToLower(p.Visibility) {
			case "public":
				return wrong, at
			case "":
				return unsure, at
			}
			return good, at
		}),
		partly(judge(devopsReview, "repository", "repositories", d.repositories, nil, func(r devopsRepository) (verdict, Resource) {
			if r.protected {
				return good, Resource{}
			}
			return wrong, Resource{ID: r.ID, Name: r.Name, Where: r.project, Note: strings.TrimPrefix(r.Default, "refs/heads/")}
		}), d.failed["repositories"]),
		partly(judge(devopsConnections, "service connection that the app can see", "service connections that the app can see", d.connections, nil, func(c devopsConnection) (verdict, Resource) {
			at := Resource{ID: c.ID, Name: c.Name, Where: c.project, Note: c.Type}
			switch {
			case c.open == nil:
				return unsure, at
			case *c.open:
				return wrong, at
			}
			return good, at
		}), d.failed["service connections"]),
		partly(judge(devopsSecrets, "connection to Azure that the app can see", "connections to Azure that the app can see", slices.DeleteFunc(slices.Clone(d.connections), func(c devopsConnection) bool { return !strings.EqualFold(c.Type, "azurerm") }), nil,
			func(c devopsConnection) (verdict, Resource) {
				at := Resource{ID: c.ID, Name: c.Name, Where: c.project}
				switch strings.ToLower(c.Authorization.Scheme) {
				case "workloadidentityfederation", "managedserviceidentity":
					return good, at
				case "":
					return unsure, at
				}
				return wrong, at
			}), d.failed["service connections"]),
		partly(judge(devopsOpenSecrets, "variable group that the app can see", "variable groups that the app can see", d.variables, nil, func(v devopsVariables) (verdict, Resource) {
			if names := v.exposed(); len(names) > 0 {
				return wrong, Resource{ID: fmt.Sprint(v.ID), Name: v.Name, Where: v.project, Note: strings.Join(names, ", ")}
			}
			return good, Resource{}
		}), d.failed["variable groups"]),
		settings(devopsForks, func(s devopsSettings) (bad, unknown []string) {
			if s.Forks != nil && !*s.Forks {
				return nil, nil // forks are not built at all
			}
			return need(s.NoForkSecrets, "secrets for forks", "Forks get secrets")
		}),
		settings(devopsScope, func(s devopsSettings) (bad, unknown []string) {
			return need(s.JobScope, "the scope of pipelines", "Pipelines reach other projects", s.ReleaseScope, "the scope of releases", "Releases reach other projects", s.RepoScope, "the scope for repositories", "Pipelines reach repositories that they do not name")
		}),
		settings(devopsInputs, func(s devopsSettings) (bad, unknown []string) {
			return need(s.SettableVars, "variables at queue time", "Anyone who starts a pipeline can set its variables", s.CleanArguments, "arguments of shell tasks", "Arguments of shell tasks are not checked")
		}),
	}
}

// partly says so when some of what a check is about could not be read. What was found to be wrong still is.
func partly(f Finding, err error) Finding {
	if err == nil {
		return f
	}
	if f.Status != Fail {
		f.Status, f.Found = NotKnown, fmt.Sprintf("Numbat could not read all of it: %v.", err)
		return f
	}
	f.Found += fmt.Sprintf(" There may be more, because Numbat could not read all of it: %v.", err)
	return f
}
