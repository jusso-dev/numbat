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
	"strconv"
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
	devopsReview = Check{ID: "DO-REPO-REVIEW", Service: DevOps, Area: "Code", Severity: "high", Title: "Every change to the main branch needs a reviewer", Problem: "The main branch can be changed without a reviewer",
		Why: "One stolen account is then enough to put an attacker's code into what you run.",
		Fix: "In the branch policies of the default branch, require at least one reviewer, and do not let people approve their own changes.", Learn: "https://learn.microsoft.com/azure/devops/repos/git/branch-policies#require-a-minimum-number-of-reviewers"}
	devopsLastPush = Check{ID: "DO-REPO-LAST-PUSH", Service: DevOps, Area: "Code", Severity: "medium", Title: "Whoever changed something last cannot approve it", Problem: "Whoever changed something last can approve it",
		Why: "With one stolen account, somebody can add their code to the pull request of a colleague, and then approve it.",
		Fix: "In the branch policies of the default branch, prohibit the most recent pusher from approving their own changes, or require two reviewers.", Learn: "https://learn.microsoft.com/azure/devops/repos/git/branch-policies#require-a-minimum-number-of-reviewers"}
	devopsResetVotes = Check{ID: "DO-REPO-RESET-VOTES", Service: DevOps, Area: "Code", Severity: "medium", Title: "Review approvals reset when new commits are pushed", Problem: "Review approvals stay valid after new commits are pushed",
		Why: "Someone can push unreviewed changes after a colleague approves a pull request, and merge them without another review.",
		Fix: "In the branch policies of the default branch, turn on Reset reviewer votes when there are new changes.", Learn: "https://learn.microsoft.com/azure/devops/repos/git/branch-policies#require-a-minimum-number-of-reviewers"}
	devopsComments = Check{ID: "DO-REPO-COMMENTS", Service: DevOps, Area: "Code", Severity: "low", Title: "Pull request comments must be resolved before merging", Problem: "Pull requests can be merged with unresolved comments",
		Why: "Security or correctness feedback raised by a reviewer can be ignored and merged straight into the default branch.",
		Fix: "In the branch policies of the default branch, turn on Check for comment resolution and make it required.", Learn: "https://learn.microsoft.com/azure/devops/repos/git/branch-policies#check-for-comment-resolution"}
	devopsBuild = Check{ID: "DO-REPO-BUILD", Service: DevOps, Area: "Code", Severity: "medium", Title: "Pull requests pass a build check before merging", Problem: "Pull requests can be merged without a build validation policy",
		Why: "Without a required build check, broken or untested code can reach the default branch before automated checks run.",
		Fix: "In the branch policies of the default branch, add a required Build validation policy pointing to an automated build pipeline.", Learn: "https://learn.microsoft.com/azure/devops/repos/git/branch-policies#build-validation"}
	devopsConnections = Check{ID: "DO-CONNECTION-OPEN", Service: DevOps, Area: "Connections", Severity: "high", Title: "A pipeline has to be allowed to use a service connection", Problem: "Any pipeline can use a service connection",
		Why: "Whoever can add a pipeline can then reach whatever the connection opens, such as your Azure subscription.",
		Fix: "In the service connection, under Security, restrict the permission. Then allow the pipelines that need it.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/library/service-endpoints"}
	devopsConnectionChecks = Check{ID: "DO-CONNECTION-CHECKS", Service: DevOps, Area: "Connections", Severity: "high", Title: "Service connections enforce approval, branch or template checks", Problem: "A service connection has no approval, branch or template check",
		Why: "Without an active approval, branch control or required template check on a service connection, an unreviewed branch in an allowed pipeline can still reach your Azure subscription or external service.",
		Fix: "In Project settings, Service connections, open the connection, choose Approvals and checks, and add an enabled Approval, Branch control or Required template check.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/process/approvals"}
	devopsQueueOpen = Check{ID: "DO-QUEUE-OPEN", Service: DevOps, Area: "Pipelines", Severity: "high", Title: "Self-hosted agent pools restrict which pipelines may run on them", Problem: "Any pipeline can run on a self-hosted agent pool",
		Why: "Self-hosted build agents sit inside your network and often reach internal servers or hold cloud identities. Allowing every pipeline to use them lets anyone who can edit a pipeline run code inside your network.",
		Fix: "In Project settings, Agent pools, open each self-hosted pool, choose Security, and restrict pipeline permissions to only the pipelines that need it.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/agents/pools-queues"}
	devopsQueueChecks = Check{ID: "DO-QUEUE-CHECKS", Service: DevOps, Area: "Pipelines", Severity: "high", Title: "Self-hosted agent pools enforce approval, branch or template checks", Problem: "A self-hosted agent pool has no approval, branch or template check",
		Why: "Without an active approval, branch control or required template check on a self-hosted agent pool, an unreviewed branch in an allowed pipeline can execute code inside your internal network.",
		Fix: "In Project settings, Agent pools, open each self-hosted pool, choose Approvals and checks, and add an enabled Approval, Branch control or Required template check.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/process/approvals"}
	devopsSecrets = Check{ID: "DO-CONNECTION-SECRET", Service: DevOps, Area: "Connections", Severity: "medium", Title: "Connections to Azure have no stored secret", Problem: "Connections to Azure use a stored secret",
		Why: "A secret can be copied and used from anywhere until it expires. Workload identity federation has none.",
		Fix: "In the service connection, choose Convert to use workload identity federation.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/library/connect-to-azure"}
	devopsOpenSecrets = Check{ID: "DO-VARIABLES-SECRET", Service: DevOps, Area: "Pipelines", Severity: "high", Title: "Passwords in variable groups are kept secret", Problem: "A variable group shows what looks like a password",
		Why: "Everybody who can see the group can read the value, and it ends up in build logs.",
		Fix: "Change the value where it is used, because people have seen it. Then keep the new one in Key Vault, or lock the variable.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/process/set-secret-variables"}
	devopsVariablesOpen = Check{ID: "DO-VARIABLES-OPEN", Service: DevOps, Area: "Pipelines", Severity: "high", Title: "A pipeline has to be allowed to use a variable group", Problem: "Any pipeline can read a variable group",
		Why: "Whoever can add or edit a pipeline in the project can then read every variable and secret in the group.",
		Fix: "In Library, open the variable group, choose Pipeline permissions, and restrict access so only the pipelines that need it can read it.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/library/variable-groups"}
	devopsVariablesChecks = Check{ID: "DO-VARIABLES-CHECKS", Service: DevOps, Area: "Pipelines", Severity: "high", Title: "Variable groups enforce approval, branch or template checks", Problem: "A variable group has no approval, branch or template check",
		Why: "Without an active approval, branch control or required template check on a variable group, an unreviewed branch in an allowed pipeline can read secrets and variables from the group.",
		Fix: "In Library, open the variable group, choose Approvals and checks, and add an enabled Approval, Branch control or Required template check.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/process/approvals"}
	devopsEnvOpen = Check{ID: "DO-ENV-OPEN", Service: DevOps, Area: "Pipelines", Severity: "high", Title: "A pipeline has to be allowed to deploy to an environment", Problem: "Any pipeline can deploy to an environment",
		Why: "Whoever can add or edit a pipeline in the project can then deploy straight into that environment.",
		Fix: "In Pipelines, Environments, open the environment, choose Security, and restrict pipeline permissions to only the deployment pipelines that need it.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/process/environments"}
	devopsEnvChecks = Check{ID: "DO-ENV-CHECKS", Service: DevOps, Area: "Pipelines", Severity: "high", Title: "Deployment environments enforce approval, branch or template checks", Problem: "An environment has no approval, branch or template check",
		Why: "Without an active approval, branch control or required template check, an unreviewed build or untrusted branch can deploy directly into the environment.",
		Fix: "In Pipelines, Environments, open the environment, choose Approvals and checks, and add an enabled Approval, Branch control or Required template check.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/process/approvals"}
	devopsSecureFileOpen = Check{ID: "DO-SECUREFILE-OPEN", Service: DevOps, Area: "Pipelines", Severity: "high", Title: "A pipeline has to be allowed to use a secure file", Problem: "Any pipeline can download a secure file",
		Why: "Secure files store signing certificates, SSH keys and credential files. Allowing every pipeline to read them lets anyone who can edit a pipeline exfiltrate those secrets.",
		Fix: "In Library, Secure files, open each secure file, choose Pipeline permissions, and restrict access to only the pipelines that need it.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/library/secure-files"}
	devopsSecureFileChecks = Check{ID: "DO-SECUREFILE-CHECKS", Service: DevOps, Area: "Pipelines", Severity: "high", Title: "Secure files enforce approval, branch or template checks", Problem: "A secure file has no approval, branch or template check",
		Why: "Without an active approval, branch control or required template check on a secure file, an unreviewed branch in an allowed pipeline can download signing certificates or private keys.",
		Fix: "In Library, Secure files, open each secure file, choose Approvals and checks, and add an enabled Approval, Branch control or Required template check.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/process/approvals"}
	devopsForks = Check{ID: "DO-PIPELINE-FORKS", Service: DevOps, Area: "Pipelines", Severity: "high", Title: "Builds of forks get no secrets", Problem: "Builds of forks can get your secrets",
		Why: "Somebody can fork the repository, change the build, and have it send your secrets to them.",
		Fix: "Under Project settings, Pipelines, Settings, limit building pull requests from forked repositories, and do not make secrets available to them.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/security/misc#dont-provide-secrets-to-fork-builds"}
	devopsForkApproval = Check{ID: "DO-PIPELINE-FORK-APPROVAL", Service: DevOps, Area: "Pipelines", Severity: "high", Title: "Fork pull requests require a team member comment before building", Problem: "Fork pull requests can trigger builds without a team member comment",
		Why: "Without a comment gate, anyone who forks a repository can open a pull request that runs arbitrary code on your build agents automatically.",
		Fix: "Under Project settings, Pipelines, Settings, require a comment from a team member before building pull requests from forked repositories.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/repos/github#comment-triggers"}
	devopsScope = Check{ID: "DO-PIPELINE-SCOPE", Service: DevOps, Area: "Pipelines", Severity: "medium", Title: "Pipelines only reach their own project and repositories", Problem: "Pipelines reach more than their own project",
		Why: "A pipeline that somebody has taken over can then read and change the code of other teams.",
		Fix: "Under Project settings, Pipelines, Settings, turn on the limits for the job authorization scope, and protect access to repositories in YAML pipelines.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/process/access-tokens"}
	devopsInputs = Check{ID: "DO-PIPELINE-INPUTS", Service: DevOps, Area: "Pipelines", Severity: "medium", Title: "People cannot slip commands into a pipeline", Problem: "People can slip commands into a pipeline",
		Why: "Somebody who may only start a pipeline can then run what they like in it, with all of its rights.",
		Fix: "Under Project settings, Pipelines, Settings, limit variables that can be set at queue time, and turn on shell tasks arguments validation.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/security/inputs"}
	devopsBadges = Check{ID: "DO-PIPELINE-BADGES", Service: DevOps, Area: "Pipelines", Severity: "medium", Title: "Pipeline status badges require signing in", Problem: "Pipeline status badges are visible without signing in",
		Why: "Public status badges reveal pipeline names and build health to anyone on the internet, which helps attackers map internal projects.",
		Fix: "Under Project settings, Pipelines, Settings, turn on Disable anonymous access to badges.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/security/misc"}
	devopsClassic = Check{ID: "DO-PIPELINE-CLASSIC", Service: DevOps, Area: "Pipelines", Severity: "medium", Title: "Classic build and release pipeline creation is disabled", Problem: "Classic build or release pipelines can still be created",
		Why: "Classic pipelines edited in the portal bypass Git pull-request review, branch policies and version-controlled history.",
		Fix: "Under Project settings, Pipelines, Settings, disable creation of classic build and classic release pipelines so changes go through reviewed YAML.", Learn: "https://learn.microsoft.com/azure/devops/pipelines/security/misc#disable-creation-of-classic-build-and-classic-release-pipelines"}
)

// Branch policy type IDs are the same in every Azure DevOps organisation.
const (
	reviewersPolicy       = "fa4e907d-c16b-4a4c-9dfa-4906e5d171dd"
	commentPolicy         = "c6a1889d-b943-4856-b76f-9e46bb6b0df2"
	buildValidationPolicy = "0609b952-1397-4640-95ec-e00a01b2c241"

	approvalCheckType   = "8c6f20a7-a545-4486-9777-f762fafe0d4d"
	taskCheckType       = "fe1de3ee-a436-41b4-bb20-f6eb4cb879a7"
	branchControlTaskID = "86b05a0c-73e6-4f7d-b3cf-e38f3b39a75b"
	extendsCheckType    = "13497468-0f18-4962-b1a6-57900d2570e1"
)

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
	project               string
	JobScope              *bool `json:"enforceJobAuthScope"`
	ReleaseScope          *bool `json:"enforceJobAuthScopeForReleases"`
	RepoScope             *bool `json:"enforceReferencedRepoScopedToken"`
	SettableVars          *bool `json:"enforceSettableVar"`
	CleanArguments        *bool `json:"enableShellTasksArgsSanitizing"`
	Forks                 *bool `json:"buildsEnabledForForks"`
	NoForkSecrets         *bool `json:"enforceNoAccessToSecretsFromForks"`
	ForkLimits            *bool `json:"forkProtectionEnabled"` // without it, each pipeline decides
	CommentForPR          *bool `json:"isCommentRequiredForPullRequest"`
	CommentForNonTeam     *bool `json:"requireCommentsForNonTeamMembersOnly"`
	CommentForNonContrib  *bool `json:"requireCommentsForNonTeamMemberAndNonContributors"`
	BadgesPrivate         *bool `json:"statusBadgesArePrivate"`
	DisableClassicBuild   *bool `json:"disableClassicBuildPipelineCreation"`
	DisableClassicRelease *bool `json:"disableClassicReleasePipelineCreation"`
}

type devopsConnection struct {
	project, projectID string
	open               *bool // nil if nobody may say
	openErr            string
	checksRead         bool
	checksErr          string
	guarded            bool
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Type               string `json:"type"`
	Authorization      struct {
		Scheme string `json:"scheme"`
	} `json:"authorization"`
}

type devopsQueue struct {
	project       string
	open          *bool
	openErr       string
	checksRead    bool
	checksErr     string
	guarded       bool
	hostedUnknown bool
	ID            int    `json:"id"`
	Name          string `json:"name"`
	Pool          *struct {
		ID       int    `json:"id"`
		Name     string `json:"name"`
		IsHosted *bool  `json:"isHosted"`
	} `json:"pool"`
}

type devopsRepository struct {
	project            string
	reviewed, separate bool // somebody has to approve a change, and that cannot be who made it last
	resetVotes         *bool
	resetUnknown       bool
	commentsResolved   bool
	buildValidated     bool
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Default            string `json:"defaultBranch"`
	Disabled           bool   `json:"isDisabled"`
}

func (r *devopsRepository) at() Resource {
	return Resource{ID: r.ID, Name: r.Name, Where: r.project, Note: strings.TrimPrefix(r.Default, "refs/heads/")}
}

type devopsVariables struct {
	project    string
	open       *bool
	openErr    string
	checksRead bool
	checksErr  string
	guarded    bool
	ID         int    `json:"id"`
	Name       string `json:"name"`
	Variables  map[string]struct {
		Value  json.RawMessage `json:"value"`
		Secret bool            `json:"isSecret"`
	} `json:"variables"`
}

type devopsEnvironment struct {
	project    string
	open       *bool
	openErr    string
	checksRead bool
	checksErr  string
	guarded    bool
	ID         int    `json:"id"`
	Name       string `json:"name"`
}

type devopsSecureFile struct {
	project    string
	open       *bool
	openErr    string
	checksRead bool
	checksErr  string
	guarded    bool
	ID         string `json:"id"`
	Name       string `json:"name"`
}

type devopsCheckConfig struct {
	Disabled bool `json:"isDisabled"`
	Type     struct {
		ID   string `json:"id"`
		Name string `json:"name"`
	} `json:"type"`
	Settings struct {
		DefinitionRef struct {
			ID   string `json:"id"`
			Name string `json:"name"`
		} `json:"definitionRef"`
	} `json:"settings"`
}

func (c *devopsCheckConfig) guardsDeployment() bool {
	if c.Disabled {
		return false
	}
	if strings.EqualFold(c.Type.ID, approvalCheckType) || strings.EqualFold(c.Type.Name, "Approval") {
		return true
	}
	if (strings.EqualFold(c.Type.ID, taskCheckType) || strings.EqualFold(c.Type.Name, "Task Check")) &&
		(strings.EqualFold(c.Settings.DefinitionRef.ID, branchControlTaskID) || strings.EqualFold(c.Settings.DefinitionRef.Name, "evaluatebranchprotection")) {
		return true
	}
	if strings.EqualFold(c.Type.ID, extendsCheckType) || strings.EqualFold(c.Type.Name, "ExtendsCheck") {
		return true
	}
	return false
}

type devopsPolicy struct {
	Enabled  bool `json:"isEnabled"`
	Blocking bool `json:"isBlocking"`
	Deleted  bool `json:"isDeleted"`
	Type     struct {
		ID string `json:"id"`
	} `json:"type"`
	Settings struct {
		Approvers         int   `json:"minimumApproverCount"`
		OwnCounts         bool  `json:"creatorVoteCounts"`
		NoLastPush        bool  `json:"blockLastPusherVote"`
		ResetVotes        *bool `json:"resetOnSourcePush"`
		BuildDefinitionID int   `json:"buildDefinitionId"`
		Scope             []struct {
			Ref        string  `json:"refName"`
			Match      string  `json:"matchKind"`
			Repository *string `json:"repositoryId"`
		} `json:"scope"`
	} `json:"settings"`
}

// coversBranch reports whether a policy's scope applies to the default branch of a repository.
func (p *devopsPolicy) coversBranch(r *devopsRepository) bool {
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

// protects reports whether a policy asks for an approval of every pull request to the default branch of a repository, by somebody
// who did not open it.
func (p *devopsPolicy) protects(r *devopsRepository) bool {
	if !p.Enabled || !p.Blocking || p.Deleted || p.Type.ID != reviewersPolicy || p.Settings.Approvers < 1 || p.Settings.OwnCounts {
		return false
	}
	return p.coversBranch(r)
}

// requiresResolvedComments reports whether a blocking policy requires pull request comments to be resolved on the default branch.
func (p *devopsPolicy) requiresResolvedComments(r *devopsRepository) bool {
	return p.Enabled && p.Blocking && !p.Deleted && strings.EqualFold(p.Type.ID, commentPolicy) && p.coversBranch(r)
}

// requiresBuildValidation reports whether a blocking policy requires a build pipeline to pass before merging to the default branch.
func (p *devopsPolicy) requiresBuildValidation(r *devopsRepository) bool {
	return p.Enabled && p.Blocking && !p.Deleted && strings.EqualFold(p.Type.ID, buildValidationPolicy) && p.Settings.BuildDefinitionID > 0 && p.coversBranch(r)
}

// secretName is what people call a variable that should be secret.
var secretName = regexp.MustCompile(`(?i)passw|passphrase|pwd|secret|(?:api|access|private|account|storage|shared|sas|signing|encryption)[-_.]?key|connection[-_.]?string|(?:^|[-_.])(?:pass|pat|sas)$|token$`)

// aboutSecret is the end of a name that is about a password, and not one.
var aboutSecret = regexp.MustCompile(`(?i)(?:name|id|length|uri|url|path|version|expiry|expires|count|enabled|policy|file|scope)$`)

func (v *devopsVariables) exposed() []string {
	var out []string
	for name, x := range v.Variables {
		value := strings.Trim(string(x.Value), `"`)
		// One that refers to another variable gives nothing away.
		if !x.Secret && value != "" && value != "null" && !strings.HasPrefix(value, "$(") && secretName.MatchString(name) && !aboutSecret.MatchString(name) {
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
	header := map[string]string{"Authorization": "Bearer " + token}
	ask := func(path string, into any) error {
		return call(ctx, client, http.MethodGet, base+path, header, nil, into)
	}
	projects, err := every[devopsProject](ctx, client, base+"/_apis/projects?$top=200&api-version=7.1", header)
	if err != nil {
		return nil, fmt.Errorf("the projects of %s could not be listed: %w", config.Organisation, err)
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

		pipelineOpen := func(kind, id string) (*bool, string) {
			var may struct {
				All *struct {
					Authorized bool `json:"authorized"`
				} `json:"allPipelines"`
			}
			err := ask(in+"pipelines/pipelinepermissions/"+kind+"/"+url.PathEscape(id)+"?api-version=7.1-preview.1", &may)
			if err == nil {
				open := may.All != nil && may.All.Authorized
				return &open, ""
			}
			return nil, err.Error()
		}

		hasGuardCheck := func(resourceType, resourceID string) (read, guarded bool, errNote string) {
			checks, cerr := every[devopsCheckConfig](ctx, client, base+in+"pipelines/checks/configurations?resourceType="+url.QueryEscape(resourceType)+"&resourceId="+url.QueryEscape(resourceID)+"&$expand=settings&api-version=7.1-preview.1", header)
			if cerr != nil {
				return false, false, cerr.Error()
			}
			for i := range checks {
				if checks[i].guardsDeployment() {
					return true, true, ""
				}
			}
			return true, false, ""
		}

		connections, err := every[devopsConnection](ctx, client, base+in+"serviceendpoint/endpoints?api-version=7.1", header)
		fail("service connections", err)
		for _, c := range connections {
			c.project, c.projectID = p.Name, p.ID
			c.open, c.openErr = pipelineOpen("endpoint", c.ID)
			c.checksRead, c.guarded, c.checksErr = hasGuardCheck("endpoint", c.ID)
			d.connections = append(d.connections, c)
		}

		groups, err := every[devopsVariables](ctx, client, base+in+"distributedtask/variablegroups?api-version=7.1", header)
		fail("variable groups", err)
		for _, g := range groups {
			g.project = p.Name
			g.open, g.openErr = pipelineOpen("variablegroup", strconv.Itoa(g.ID))
			g.checksRead, g.guarded, g.checksErr = hasGuardCheck("variablegroup", strconv.Itoa(g.ID))
			d.variables = append(d.variables, g)
		}

		envs, err := every[devopsEnvironment](ctx, client, base+in+"distributedtask/environments?api-version=7.1", header)
		fail("environments", err)
		for _, e := range envs {
			e.project = p.Name
			e.open, e.openErr = pipelineOpen("environment", strconv.Itoa(e.ID))
			e.checksRead, e.guarded, e.checksErr = hasGuardCheck("environment", strconv.Itoa(e.ID))
			d.environments = append(d.environments, e)
		}

		queues, err := every[devopsQueue](ctx, client, base+in+"distributedtask/queues?api-version=7.1", header)
		fail("agent pools", err)
		for _, q := range queues {
			if q.Pool != nil && q.Pool.IsHosted != nil && *q.Pool.IsHosted {
				continue
			}
			q.project = p.Name
			if q.Pool == nil || q.Pool.IsHosted == nil {
				q.hostedUnknown = true
			} else {
				q.open, q.openErr = pipelineOpen("queue", strconv.Itoa(q.ID))
				q.checksRead, q.guarded, q.checksErr = hasGuardCheck("queue", strconv.Itoa(q.ID))
			}
			d.queues = append(d.queues, q)
		}

		files, err := every[devopsSecureFile](ctx, client, base+in+"distributedtask/securefiles?api-version=7.1-preview.1", header)
		fail("secure files", err)
		for _, sf := range files {
			sf.project = p.Name
			sf.open, sf.openErr = pipelineOpen("securefile", sf.ID)
			sf.checksRead, sf.guarded, sf.checksErr = hasGuardCheck("securefile", sf.ID)
			d.secureFiles = append(d.secureFiles, sf)
		}

		repositories, err := every[devopsRepository](ctx, client, base+in+"git/repositories?api-version=7.1", header)
		if err == nil && len(repositories) == 0 {
			err = errors.New("no repository was listed, and the app may not be allowed to see them") // it does not say so itself
		}
		policies, policyErr := every[devopsPolicy](ctx, client, base+in+"policy/configurations?api-version=7.1", header)
		err = cmp.Or(err, policyErr)
		if fail("repositories", err); err == nil {
			for _, r := range repositories {
				if r.Disabled || r.Default == "" {
					continue // nobody can change one that is off, and an empty one has no main branch
				}
				r.project = p.Name
				for i := range policies {
					x := &policies[i]
					if x.requiresResolvedComments(&r) {
						r.commentsResolved = true
					}
					if x.requiresBuildValidation(&r) {
						r.buildValidated = true
					}
					if x.protects(&r) {
						r.reviewed, r.separate = true, r.separate || x.Settings.NoLastPush || x.Settings.Approvers > 1
						// Every protecting policy must reset votes; false beats unsure, unsure beats true.
						switch {
						case x.Settings.ResetVotes == nil:
							r.resetUnknown = true
						case !*x.Settings.ResetVotes:
							f := false
							r.resetVotes = &f
						case r.resetVotes == nil:
							t := true
							r.resetVotes = &t
						}
					}
				}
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

// every reads all pages of a list. Azure DevOps says in a header where the next one starts.
func every[T any](ctx context.Context, client *http.Client, address string, header map[string]string) ([]T, error) {
	var out []T
	next := ""
	for range 200 {
		var page struct {
			Value []T `json:"value"`
		}
		answer, err := callFor(ctx, client, http.MethodGet, address+next, header, nil, &page)
		if err != nil {
			return out, err
		}
		out = append(out, page.Value...)
		token := answer.Get("x-ms-continuationtoken")
		if token == "" || len(page.Value) == 0 {
			return out, nil
		}
		next = "&continuationToken=" + url.QueryEscape(token)
	}
	return out, errPart
}

type devopsData struct {
	projects     []devopsProject
	settings     []devopsSettings
	connections  []devopsConnection
	variables    []devopsVariables
	environments []devopsEnvironment
	queues       []devopsQueue
	secureFiles  []devopsSecureFile
	repositories []devopsRepository
	failed       map[string]error
}

func (d *devopsData) findings() []Finding {
	settings := func(c Check, says func(devopsSettings) (bad, unknown []string)) Finding {
		return partly(judge(c, "project that the app can see", "projects that the app can see", d.settings, nil, func(s devopsSettings) (verdict, Resource) {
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
		judge(devopsPublic, "project that the app can see", "projects that the app can see", d.projects, nil, func(p devopsProject) (verdict, Resource) {
			at := Resource{ID: p.ID, Name: p.Name}
			switch strings.ToLower(strings.TrimSpace(p.Visibility)) {
			case "private":
				return good, at
			case "public":
				return wrong, at
			default:
				return unsure, at
			}
		}),
		partly(judge(devopsReview, "repository that the app can see", "repositories that the app can see", d.repositories, nil, func(r devopsRepository) (verdict, Resource) {
			return map[bool]verdict{true: good, false: wrong}[r.reviewed], r.at()
		}), d.failed["repositories"]),
		partly(judge(devopsLastPush, "repository with reviewers", "repositories with reviewers", slices.DeleteFunc(slices.Clone(d.repositories), func(r devopsRepository) bool { return !r.reviewed }), nil,
			func(r devopsRepository) (verdict, Resource) {
				return map[bool]verdict{true: good, false: wrong}[r.separate], r.at()
			}), d.failed["repositories"]),
		partly(judge(devopsResetVotes, "repository with reviewers", "repositories with reviewers", slices.DeleteFunc(slices.Clone(d.repositories), func(r devopsRepository) bool { return !r.reviewed }), nil,
			func(r devopsRepository) (verdict, Resource) {
				switch {
				case r.resetVotes != nil && !*r.resetVotes:
					return wrong, r.at()
				case r.resetUnknown || r.resetVotes == nil:
					return unsure, r.at()
				}
				return good, r.at()
			}), d.failed["repositories"]),
		partly(judge(devopsComments, "repository with reviewers", "repositories with reviewers", slices.DeleteFunc(slices.Clone(d.repositories), func(r devopsRepository) bool { return !r.reviewed }), nil,
			func(r devopsRepository) (verdict, Resource) {
				return map[bool]verdict{true: good, false: wrong}[r.commentsResolved], r.at()
			}), d.failed["repositories"]),
		partly(judge(devopsBuild, "repository that the app can see", "repositories that the app can see", d.repositories, nil,
			func(r devopsRepository) (verdict, Resource) {
				return map[bool]verdict{true: good, false: wrong}[r.buildValidated], r.at()
			}), d.failed["repositories"]),
		partly(judge(devopsConnections, "service connection that the app can see", "service connections that the app can see", d.connections, nil, func(c devopsConnection) (verdict, Resource) {
			at := Resource{ID: c.ID, Name: c.Name, Where: c.project, Note: c.Type}
			switch {
			case c.open == nil:
				if c.openErr != "" {
					at.Note = "Pipeline permissions could not be read: " + c.openErr
				}
				return unsure, at
			case *c.open:
				return wrong, at
			}
			return good, at
		}), d.failed["service connections"]),
		partly(judge(devopsConnectionChecks, "service connection that the app can see", "service connections that the app can see", d.connections, nil, func(c devopsConnection) (verdict, Resource) {
			at := Resource{ID: c.ID, Name: c.Name, Where: c.project, Note: c.Type}
			switch {
			case !c.checksRead:
				if c.checksErr != "" {
					at.Note = "Approvals and checks could not be read: " + c.checksErr
				}
				return unsure, at
			case !c.guarded:
				at.Note = "No active approval, branch control or required template check"
				return wrong, at
			}
			return good, at
		}), d.failed["service connections"]),
		partly(judge(devopsQueueOpen, "self-hosted agent pool that the app can see", "self-hosted agent pools that the app can see", d.queues, nil, func(q devopsQueue) (verdict, Resource) {
			at := Resource{ID: fmt.Sprint(q.ID), Name: q.Name, Where: q.project}
			switch {
			case q.hostedUnknown:
				at.Note = "Azure DevOps did not report whether this agent pool is self-hosted"
				return unsure, at
			case q.open == nil:
				if q.openErr != "" {
					at.Note = "Pipeline permissions could not be read: " + q.openErr
				}
				return unsure, at
			case *q.open:
				return wrong, at
			}
			return good, at
		}), d.failed["agent pools"]),
		partly(judge(devopsQueueChecks, "self-hosted agent pool that the app can see", "self-hosted agent pools that the app can see", d.queues, nil, func(q devopsQueue) (verdict, Resource) {
			at := Resource{ID: fmt.Sprint(q.ID), Name: q.Name, Where: q.project}
			switch {
			case q.hostedUnknown:
				at.Note = "Azure DevOps did not report whether this agent pool is self-hosted"
				return unsure, at
			case !q.checksRead:
				if q.checksErr != "" {
					at.Note = "Approvals and checks could not be read: " + q.checksErr
				}
				return unsure, at
			case !q.guarded:
				at.Note = "No active approval, branch control or required template check"
				return wrong, at
			}
			return good, at
		}), d.failed["agent pools"]),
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
		partly(judge(devopsVariablesOpen, "variable group that the app can see", "variable groups that the app can see", d.variables, nil, func(v devopsVariables) (verdict, Resource) {
			at := Resource{ID: fmt.Sprint(v.ID), Name: v.Name, Where: v.project}
			switch {
			case v.open == nil:
				if v.openErr != "" {
					at.Note = "Pipeline permissions could not be read: " + v.openErr
				}
				return unsure, at
			case *v.open:
				return wrong, at
			}
			return good, at
		}), d.failed["variable groups"]),
		partly(judge(devopsVariablesChecks, "variable group that the app can see", "variable groups that the app can see", d.variables, nil, func(v devopsVariables) (verdict, Resource) {
			at := Resource{ID: fmt.Sprint(v.ID), Name: v.Name, Where: v.project}
			switch {
			case !v.checksRead:
				if v.checksErr != "" {
					at.Note = "Approvals and checks could not be read: " + v.checksErr
				}
				return unsure, at
			case !v.guarded:
				at.Note = "No active approval, branch control or required template check"
				return wrong, at
			}
			return good, at
		}), d.failed["variable groups"]),
		partly(judge(devopsEnvOpen, "environment that the app can see", "environments that the app can see", d.environments, nil, func(e devopsEnvironment) (verdict, Resource) {
			at := Resource{ID: fmt.Sprint(e.ID), Name: e.Name, Where: e.project}
			switch {
			case e.open == nil:
				if e.openErr != "" {
					at.Note = "Pipeline permissions could not be read: " + e.openErr
				}
				return unsure, at
			case *e.open:
				return wrong, at
			}
			return good, at
		}), d.failed["environments"]),
		partly(judge(devopsEnvChecks, "environment that the app can see", "environments that the app can see", d.environments, nil, func(e devopsEnvironment) (verdict, Resource) {
			at := Resource{ID: fmt.Sprint(e.ID), Name: e.Name, Where: e.project}
			switch {
			case !e.checksRead:
				if e.checksErr != "" {
					at.Note = "Approvals and checks could not be read: " + e.checksErr
				}
				return unsure, at
			case !e.guarded:
				at.Note = "No active approval, branch control or required template check"
				return wrong, at
			}
			return good, at
		}), d.failed["environments"]),
		partly(judge(devopsSecureFileOpen, "secure file that the app can see", "secure files that the app can see", d.secureFiles, nil, func(sf devopsSecureFile) (verdict, Resource) {
			at := Resource{ID: sf.ID, Name: sf.Name, Where: sf.project}
			switch {
			case sf.open == nil:
				if sf.openErr != "" {
					at.Note = "Pipeline permissions could not be read: " + sf.openErr
				}
				return unsure, at
			case *sf.open:
				return wrong, at
			}
			return good, at
		}), d.failed["secure files"]),
		partly(judge(devopsSecureFileChecks, "secure file that the app can see", "secure files that the app can see", d.secureFiles, nil, func(sf devopsSecureFile) (verdict, Resource) {
			at := Resource{ID: sf.ID, Name: sf.Name, Where: sf.project}
			switch {
			case !sf.checksRead:
				if sf.checksErr != "" {
					at.Note = "Approvals and checks could not be read: " + sf.checksErr
				}
				return unsure, at
			case !sf.guarded:
				at.Note = "No active approval, branch control or required template check"
				return wrong, at
			}
			return good, at
		}), d.failed["secure files"]),
		settings(devopsForks, func(s devopsSettings) (bad, unknown []string) {
			if s.Forks != nil && !*s.Forks {
				return nil, nil // forks are not built at all
			}
			bad, unknown = need(s.NoForkSecrets, "secrets for forks", "Forks get secrets")
			if s.ForkLimits != nil && !*s.ForkLimits {
				unknown = append(unknown, "forks, because each pipeline decides by itself")
			}
			return bad, unknown
		}),
		settings(devopsForkApproval, func(s devopsSettings) (bad, unknown []string) {
			if s.Forks != nil && !*s.Forks {
				return nil, nil // forks are not built at all
			}
			if (s.CommentForPR != nil && *s.CommentForPR) ||
				(s.CommentForNonTeam != nil && *s.CommentForNonTeam) ||
				(s.CommentForNonContrib != nil && *s.CommentForNonContrib) {
				if s.ForkLimits != nil && !*s.ForkLimits {
					return nil, []string{"forks, because each pipeline decides by itself"}
				}
				return nil, nil
			}
			if s.CommentForPR != nil && !*s.CommentForPR &&
				s.CommentForNonTeam != nil && !*s.CommentForNonTeam &&
				s.CommentForNonContrib != nil && !*s.CommentForNonContrib {
				return []string{"Fork pull requests can trigger builds without a comment from a team member"}, nil
			}
			return nil, []string{"comment requirement for fork pull requests"}
		}),
		settings(devopsScope, func(s devopsSettings) (bad, unknown []string) {
			return need(s.JobScope, "the scope of pipelines", "Pipelines reach other projects", s.ReleaseScope, "the scope of releases", "Releases reach other projects", s.RepoScope, "the scope for repositories", "Pipelines reach repositories that they do not name")
		}),
		settings(devopsInputs, func(s devopsSettings) (bad, unknown []string) {
			return need(s.SettableVars, "variables at queue time", "Anyone who starts a pipeline can set its variables", s.CleanArguments, "arguments of shell tasks", "Arguments of shell tasks are not checked")
		}),
		settings(devopsBadges, func(s devopsSettings) (bad, unknown []string) {
			return need(s.BadgesPrivate, "anonymous access to badges", "Pipeline status badges can be viewed without signing in")
		}),
		settings(devopsClassic, func(s devopsSettings) (bad, unknown []string) {
			return need(
				s.DisableClassicBuild, "classic build pipeline creation", "Classic build pipelines can still be created",
				s.DisableClassicRelease, "classic release pipeline creation", "Classic release pipelines can still be created",
			)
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
