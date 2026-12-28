package cloud

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// organisation answers like Azure DevOps does, with one project.
func organisation(t *testing.T, answers map[string]string) DevOpsConfig {
	t.Helper()
	retryAfter = time.Millisecond
	const in = "/agency/p1/_apis/"
	base := map[string]string{
		"/agency/_apis/projects":                             `{"value":[{"id":"p1","name":"Portal","state":"wellFormed","visibility":"private"}]}`,
		in + "build/generalsettings":                         `{"enforceJobAuthScope":true,"enforceJobAuthScopeForReleases":true,"enforceReferencedRepoScopedToken":true,"enforceSettableVar":true,"enableShellTasksArgsSanitizing":true,"buildsEnabledForForks":false}`,
		in + "serviceendpoint/endpoints":                     `{"value":[{"id":"e1","name":"Production","type":"azurerm","authorization":{"scheme":"WorkloadIdentityFederation"}}]}`,
		in + "distributedtask/variablegroups":                `{"value":[]}`,
		in + "distributedtask/environments":                  `{"value":[{"id":7,"name":"Production"}]}`,
		in + "distributedtask/queues":                        `{"value":[{"id":9,"name":"Internal","pool":{"id":10,"name":"Internal","isHosted":false}},{"id":10,"name":"Azure Pipelines","pool":{"id":20,"name":"Azure Pipelines","isHosted":true}}]}`,
		in + "distributedtask/securefiles":                   `{"value":[{"id":"sf1","name":"signing.pfx"}]}`,
		in + "git/repositories":                              `{"value":[{"id":"r1","name":"portal","defaultBranch":"refs/heads/main"},{"id":"r2","name":"empty"},{"id":"r3","name":"old","defaultBranch":"refs/heads/main","isDisabled":true}]}`,
		in + "policy/configurations":                         `{"value":[` + reviewers(`{"refName":"refs/heads/main","matchKind":"Exact","repositoryId":"r1"}`, "") + `]}`,
		in + "pipelines/pipelinepermissions/endpoint/e1":     `{"resource":{"type":"endpoint","id":"e1"},"pipelines":[{"id":6,"authorized":true}]}`,
		in + "pipelines/pipelinepermissions/variablegroup/3": `{"resource":{"type":"variablegroup","id":"3"},"pipelines":[{"id":6,"authorized":true}]}`,
		in + "pipelines/pipelinepermissions/environment/7":   `{"resource":{"type":"environment","id":"7"},"pipelines":[{"id":6,"authorized":true}]}`,
		in + "pipelines/pipelinepermissions/queue/9":         `{"resource":{"type":"queue","id":"9"},"pipelines":[{"id":6,"authorized":true}]}`,
		in + "pipelines/pipelinepermissions/securefile/sf1":  `{"resource":{"type":"securefile","id":"sf1"},"pipelines":[{"id":6,"authorized":true}]}`,
		in + "pipelines/checks/configurations?endpoint":      `{"value":[{"id":21,"isDisabled":false,"type":{"id":"8c6f20a7-a545-4486-9777-f762fafe0d4d","name":"Approval"}}]}`,
		in + "pipelines/checks/configurations?environment":   `{"value":[{"id":22,"isDisabled":false,"type":{"id":"8c6f20a7-a545-4486-9777-f762fafe0d4d","name":"Approval"}}]}`,
		in + "pipelines/checks/configurations?queue":         `{"value":[{"id":24,"isDisabled":false,"type":{"id":"8c6f20a7-a545-4486-9777-f762fafe0d4d","name":"Approval"}}]}`,
		in + "pipelines/checks/configurations?securefile":    `{"value":[{"id":23,"isDisabled":false,"type":{"id":"8c6f20a7-a545-4486-9777-f762fafe0d4d","name":"Approval"}}]}`,
		in + "pipelines/checks/configurations?variablegroup": `{"value":[{"id":25,"isDisabled":false,"type":{"id":"8c6f20a7-a545-4486-9777-f762fafe0d4d","name":"Approval"}}]}`,
	}
	for k, v := range answers {
		base[strings.Replace(k, "~", in, 1)] = v
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			_ = r.ParseForm()
			if r.Form.Get("scope") != "https://app.vssps.visualstudio.com/.default" {
				t.Errorf("a token for %s", r.Form.Get("scope"))
			}
			_, _ = fmt.Fprint(w, `{"access_token":"t"}`)
			return
		}
		if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer t" || !strings.HasPrefix(r.URL.Query().Get("api-version"), "7.1") {
			t.Errorf("%s %s", r.Method, r.URL)
		}
		if strings.HasSuffix(r.URL.Path, "pipelines/checks/configurations") {
			q := r.URL.Query()
			rt := q.Get("resourceType")
			if (rt != "environment" && rt != "endpoint" && rt != "securefile" && rt != "queue" && rt != "variablegroup") || q.Get("resourceId") == "" || q.Get("$expand") != "settings" {
				t.Errorf("unexpected checks query: %s", r.URL)
			}
		}
		answer, ok := base[r.URL.Path]
		if !ok {
			answer, ok = base[r.URL.Path+"?"+r.URL.Query().Get("resourceType")]
		}
		if !ok {
			t.Errorf("it asked for %s", r.URL)
		}
		var status int
		if _, err := fmt.Sscanf(answer, "%d", &status); err == nil {
			w.WriteHeader(status)
			return
		}
		_, _ = fmt.Fprint(w, answer)
	}))
	t.Cleanup(srv.Close)
	return DevOpsConfig{Organisation: "agency", BaseURL: srv.URL, App: AzureConfig{TenantID: "t", ClientID: "c", ClientSecret: "s", AuthorityURL: srv.URL}}
}

func reviewers(scope, more string) string {
	return `{"isEnabled":true,"isBlocking":true,"type":{"id":"` + reviewersPolicy + `"},"settings":{"minimumApproverCount":1,"creatorVoteCounts":false,"scope":[` + scope + `]}` + more + `}`
}

func comments(enabled, blocking, deleted bool, scope string) string {
	return fmt.Sprintf(`{"isEnabled":%v,"isBlocking":%v,"isDeleted":%v,"type":{"id":"%s"},"settings":{"scope":[%s]}}`, enabled, blocking, deleted, commentPolicy, scope)
}

func buildPolicy(enabled, blocking, deleted bool, defID int, scope string) string {
	return fmt.Sprintf(`{"isEnabled":%v,"isBlocking":%v,"isDeleted":%v,"type":{"id":"%s"},"settings":{"buildDefinitionId":%d,"scope":[%s]}}`, enabled, blocking, deleted, buildValidationPolicy, defID, scope)
}

func TestEachDevOpsSettingIsJudgedByWhatItSays(t *testing.T) {
	const (
		settings, policies, endpoints, variables, allowed = "~build/generalsettings", "~policy/configurations", "~serviceendpoint/endpoints", "~distributedtask/variablegroups", "~pipelines/pipelinepermissions/endpoint/e1"
		varAllowed, varChecks                             = "~pipelines/pipelinepermissions/variablegroup/3", "~pipelines/checks/configurations?variablegroup"
		envs, envAllowed, envChecks                       = "~distributedtask/environments", "~pipelines/pipelinepermissions/environment/7", "~pipelines/checks/configurations"
		connChecks, queues, queueAllowed, queueChecks     = "~pipelines/checks/configurations?endpoint", "~distributedtask/queues", "~pipelines/pipelinepermissions/queue/9", "~pipelines/checks/configurations?queue"
		secFiles, secFileAllowed, secFileChecks           = "~distributedtask/securefiles", "~pipelines/pipelinepermissions/securefile/sf1", "~pipelines/checks/configurations?securefile"
	)
	list := func(items ...string) string { return `{"value":[` + strings.Join(items, ",") + `]}` }
	main := `{"refName":"refs/heads/main","matchKind":"Exact","repositoryId":"r1"}`
	for name, c := range map[string]struct {
		path, answer, check, want string
		extra                     map[string]string
	}{
		"private":                      {check: devopsPublic.ID, want: Pass},
		"public":                       {path: "/agency/_apis/projects", answer: list(`{"id":"p1","name":"Portal","visibility":"public"}`), check: devopsPublic.ID, want: Fail},
		"it does not say":              {path: "/agency/_apis/projects", answer: list(`{"id":"p1","name":"Portal"}`), check: devopsPublic.ID, want: NotKnown},
		"unrecognised visibility":      {path: "/agency/_apis/projects", answer: list(`{"id":"p1","name":"Portal","visibility":"enterprise"}`), check: devopsPublic.ID, want: NotKnown},
		"reviewed":                     {check: devopsReview.ID, want: Pass},
		"nothing is listed":            {path: "~git/repositories", answer: list(), check: devopsReview.ID, want: NotKnown},
		"the last pusher approves":     {check: devopsLastPush.ID, want: Fail},
		"the last pusher does not":     {path: policies, answer: list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"blockLastPusherVote":true`, 1)), check: devopsLastPush.ID, want: Pass},
		"two people approve":           {path: policies, answer: list(strings.Replace(reviewers(main, ""), `"minimumApproverCount":1`, `"minimumApproverCount":2`, 1)), check: devopsLastPush.ID, want: Pass},
		"there are no reviewers":       {path: policies, answer: list(), check: devopsLastPush.ID, want: Nothing},
		"reset votes enabled":          {path: policies, answer: list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":true`, 1)), check: devopsResetVotes.ID, want: Pass},
		"reset votes disabled":         {path: policies, answer: list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":false`, 1)), check: devopsResetVotes.ID, want: Fail},
		"reset votes omitted":          {check: devopsResetVotes.ID, want: NotKnown},
		"reset votes null":             {path: policies, answer: list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":null`, 1)), check: devopsResetVotes.ID, want: NotKnown},
		"reset votes no reviewers":     {path: policies, answer: list(), check: devopsResetVotes.ID, want: Nothing},
		"reset votes unreadable":       {path: policies, answer: "403", check: devopsResetVotes.ID, want: NotKnown},
		"reset votes mixed true false": {path: policies, answer: list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":true`, 1), strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":false`, 1)), check: devopsResetVotes.ID, want: Fail},
		"reset votes mixed true nil":   {path: policies, answer: list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":true`, 1), reviewers(main, "")), check: devopsResetVotes.ID, want: NotKnown},
		"reset votes mixed false nil":  {path: policies, answer: list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":false`, 1), reviewers(main, "")), check: devopsResetVotes.ID, want: Fail},
		"comments blocking passes":     {path: policies, answer: list(reviewers(main, ""), comments(true, true, false, main)), check: devopsComments.ID, want: Pass},
		"comments default branch pass": {path: policies, answer: list(reviewers(main, ""), comments(true, true, false, `{"refName":null,"matchKind":"DefaultBranch","repositoryId":null}`)), check: devopsComments.ID, want: Pass},
		"comments missing fails":       {check: devopsComments.ID, want: Fail},
		"comments non-blocking fails":  {path: policies, answer: list(reviewers(main, ""), comments(true, false, false, main)), check: devopsComments.ID, want: Fail},
		"comments disabled fails":      {path: policies, answer: list(reviewers(main, ""), comments(false, true, false, main)), check: devopsComments.ID, want: Fail},
		"comments deleted fails":       {path: policies, answer: list(reviewers(main, ""), comments(true, true, true, main)), check: devopsComments.ID, want: Fail},
		"comments wrong branch fails":  {path: policies, answer: list(reviewers(main, ""), comments(true, true, false, `{"refName":"refs/heads/release","matchKind":"Exact","repositoryId":"r1"}`)), check: devopsComments.ID, want: Fail},
		"comments no reviewers":        {path: policies, answer: list(comments(true, true, false, main)), check: devopsComments.ID, want: Nothing},
		"comments unreadable":          {path: policies, answer: "403", check: devopsComments.ID, want: NotKnown},
		"build blocking passes":        {path: policies, answer: list(buildPolicy(true, true, false, 12, main)), check: devopsBuild.ID, want: Pass},
		"build default branch passes":  {path: policies, answer: list(buildPolicy(true, true, false, 12, `{"refName":null,"matchKind":"DefaultBranch","repositoryId":null}`)), check: devopsBuild.ID, want: Pass},
		"build prefix passes":          {path: policies, answer: list(buildPolicy(true, true, false, 12, `{"refName":"refs/heads/","matchKind":"Prefix","repositoryId":"r1"}`)), check: devopsBuild.ID, want: Pass},
		"build missing fails":          {check: devopsBuild.ID, want: Fail},
		"build non-blocking fails":     {path: policies, answer: list(buildPolicy(true, false, false, 12, main)), check: devopsBuild.ID, want: Fail},
		"build disabled fails":         {path: policies, answer: list(buildPolicy(false, true, false, 12, main)), check: devopsBuild.ID, want: Fail},
		"build deleted fails":          {path: policies, answer: list(buildPolicy(true, true, true, 12, main)), check: devopsBuild.ID, want: Fail},
		"build wrong branch fails":     {path: policies, answer: list(buildPolicy(true, true, false, 12, `{"refName":"refs/heads/release","matchKind":"Exact","repositoryId":"r1"}`)), check: devopsBuild.ID, want: Fail},
		"build zero definition fails":  {path: policies, answer: list(buildPolicy(true, true, false, 0, main)), check: devopsBuild.ID, want: Fail},
		"build unreadable":             {path: policies, answer: "403", check: devopsBuild.ID, want: NotKnown},
		"no policy":                    {path: policies, answer: list(), check: devopsReview.ID, want: Fail},
		"for all repositories":         {path: policies, answer: list(reviewers(`{"refName":"refs/heads/main","matchKind":"Exact","repositoryId":null}`, "")), check: devopsReview.ID, want: Pass},
		"for default branches":         {path: policies, answer: list(reviewers(`{"refName":null,"matchKind":"DefaultBranch","repositoryId":null}`, "")), check: devopsReview.ID, want: Pass},
		"for a prefix":                 {path: policies, answer: list(reviewers(`{"refName":"refs/heads/","matchKind":"Prefix","repositoryId":"r1"}`, "")), check: devopsReview.ID, want: Pass},
		"for another branch":           {path: policies, answer: list(reviewers(`{"refName":"refs/heads/release","matchKind":"Exact","repositoryId":"r1"}`, "")), check: devopsReview.ID, want: Fail},
		"for another repository":       {path: policies, answer: list(reviewers(`{"refName":"refs/heads/main","matchKind":"Exact","repositoryId":"r9"}`, "")), check: devopsReview.ID, want: Fail},
		"it only warns":                {path: policies, answer: list(strings.Replace(reviewers(main, ""), `"isBlocking":true`, `"isBlocking":false`, 1)), check: devopsReview.ID, want: Fail},
		"it is off":                    {path: policies, answer: list(strings.Replace(reviewers(main, ""), `"isEnabled":true`, `"isEnabled":false`, 1)), check: devopsReview.ID, want: Fail},
		"people approve their own":     {path: policies, answer: list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":true`, 1)), check: devopsReview.ID, want: Fail},
		"another kind of policy":       {path: policies, answer: list(strings.Replace(reviewers(main, ""), reviewersPolicy, "other", 1)), check: devopsReview.ID, want: Fail},
		"policies cannot be read":      {path: policies, answer: "403", check: devopsReview.ID, want: NotKnown},
		"some pipelines":               {check: devopsConnections.ID, want: Pass},
		"every pipeline":               {path: allowed, answer: `{"allPipelines":{"authorized":true}}`, check: devopsConnections.ID, want: Fail},
		"nobody may say":               {path: allowed, answer: "403", check: devopsConnections.ID, want: NotKnown},
		"connections cannot be read":   {path: endpoints, answer: "403", check: devopsConnections.ID, want: NotKnown},
		"no connections":               {path: endpoints, answer: list(), check: devopsConnections.ID, want: Nothing},
		"no secret":                    {check: devopsSecrets.ID, want: Pass},
		"a stored secret":              {path: endpoints, answer: list(`{"id":"e1","name":"P","type":"azurerm","authorization":{"scheme":"ServicePrincipal"}}`), check: devopsSecrets.ID, want: Fail},
		"a secret for something else":  {path: endpoints, answer: list(`{"id":"e1","name":"P","type":"npm","authorization":{"scheme":"Token"}}`), check: devopsSecrets.ID, want: Nothing},
		"a password in sight":          {path: variables, answer: list(`{"id":3,"name":"g","variables":{"DB_PASSWORD":{"value":"hunter2"},"region":{"value":"au"}}}`), check: devopsOpenSecrets.ID, want: Fail},
		"a password that is locked":    {path: variables, answer: list(`{"id":3,"name":"g","variables":{"DB_PASSWORD":{"value":null,"isSecret":true},"token_url":{"value":"x"}}}`), check: devopsOpenSecrets.ID, want: Pass},
		"a password from elsewhere":    {path: variables, answer: list(`{"id":3,"name":"g","variables":{"DB_PASSWORD":{"value":"$(vaultPassword)"}}}`), check: devopsOpenSecrets.ID, want: Pass},
		"var group none":               {check: devopsVariablesOpen.ID, want: Nothing},
		"var group restricted":         {path: variables, answer: list(`{"id":3,"name":"g","variables":{}}`), check: devopsVariablesOpen.ID, want: Pass},
		"var group open":               {path: variables, answer: list(`{"id":3,"name":"g","variables":{}}`), extra: map[string]string{varAllowed: `{"allPipelines":{"authorized":true}}`}, check: devopsVariablesOpen.ID, want: Fail},
		"var group perms unreadable":   {path: variables, answer: list(`{"id":3,"name":"g","variables":{}}`), extra: map[string]string{varAllowed: "403"}, check: devopsVariablesOpen.ID, want: NotKnown},
		"var groups unreadable":        {path: variables, answer: "403", check: devopsVariablesOpen.ID, want: NotKnown},
		"var group checks none":        {check: devopsVariablesChecks.ID, want: Nothing},
		"var group check approval":     {path: variables, answer: list(`{"id":3,"name":"g","variables":{}}`), check: devopsVariablesChecks.ID, want: Pass},
		"var group check branch":       {path: variables, answer: list(`{"id":3,"name":"g","variables":{}}`), extra: map[string]string{varChecks: list(`{"id":51,"isDisabled":false,"type":{"id":"` + taskCheckType + `","name":"Task Check"},"settings":{"definitionRef":{"id":"` + branchControlTaskID + `","name":"evaluatebranchprotection"}}}`)}, check: devopsVariablesChecks.ID, want: Pass},
		"var group check template":     {path: variables, answer: list(`{"id":3,"name":"g","variables":{}}`), extra: map[string]string{varChecks: list(`{"id":52,"isDisabled":false,"type":{"id":"` + extendsCheckType + `","name":"ExtendsCheck"}}`)}, check: devopsVariablesChecks.ID, want: Pass},
		"var group check empty":        {path: variables, answer: list(`{"id":3,"name":"g","variables":{}}`), extra: map[string]string{varChecks: list()}, check: devopsVariablesChecks.ID, want: Fail},
		"var group check disabled":     {path: variables, answer: list(`{"id":3,"name":"g","variables":{}}`), extra: map[string]string{varChecks: list(`{"id":53,"isDisabled":true,"type":{"id":"` + approvalCheckType + `","name":"Approval"}}`)}, check: devopsVariablesChecks.ID, want: Fail},
		"var group check lock only":    {path: variables, answer: list(`{"id":3,"name":"g","variables":{}}`), extra: map[string]string{varChecks: list(`{"id":54,"isDisabled":false,"type":{"id":"2ef31ad6-baa0-403a-8b45-2cbc9b4e5563","name":"ExclusiveLock"}}`)}, check: devopsVariablesChecks.ID, want: Fail},
		"var group checks unreadable":  {path: variables, answer: list(`{"id":3,"name":"g","variables":{}}`), extra: map[string]string{varChecks: "403"}, check: devopsVariablesChecks.ID, want: NotKnown},
		"var group checks list unread": {path: variables, answer: "403", check: devopsVariablesChecks.ID, want: NotKnown},
		"env restricted":               {check: devopsEnvOpen.ID, want: Pass},
		"env open":                     {path: envAllowed, answer: `{"allPipelines":{"authorized":true}}`, check: devopsEnvOpen.ID, want: Fail},
		"env perms unreadable":         {path: envAllowed, answer: "403", check: devopsEnvOpen.ID, want: NotKnown},
		"envs unreadable":              {path: envs, answer: "403", check: devopsEnvOpen.ID, want: NotKnown},
		"no envs open":                 {path: envs, answer: list(), check: devopsEnvOpen.ID, want: Nothing},
		"env check approval":           {check: devopsEnvChecks.ID, want: Pass},
		"env check branch control":     {path: envChecks, answer: list(`{"id":23,"isDisabled":false,"type":{"id":"` + taskCheckType + `","name":"Task Check"},"settings":{"definitionRef":{"id":"` + branchControlTaskID + `","name":"evaluatebranchprotection"}}}`), check: devopsEnvChecks.ID, want: Pass},
		"env check required template":  {path: envChecks, answer: list(`{"id":24,"isDisabled":false,"type":{"id":"` + extendsCheckType + `","name":"ExtendsCheck"}}`), check: devopsEnvChecks.ID, want: Pass},
		"env check empty":              {path: envChecks, answer: list(), check: devopsEnvChecks.ID, want: Fail},
		"env check disabled approval":  {path: envChecks, answer: list(`{"id":25,"isDisabled":true,"type":{"id":"` + approvalCheckType + `","name":"Approval"}}`), check: devopsEnvChecks.ID, want: Fail},
		"env check exclusive lock":     {path: envChecks, answer: list(`{"id":26,"isDisabled":false,"type":{"id":"2ef31ad6-baa0-403a-8b45-2cbc9b4e5563","name":"ExclusiveLock"}}`), check: devopsEnvChecks.ID, want: Fail},
		"env check business hours":     {path: envChecks, answer: list(`{"id":27,"isDisabled":false,"type":{"id":"` + taskCheckType + `","name":"Task Check"},"settings":{"definitionRef":{"id":"00000000-0000-0000-0000-000000000001","name":"businesshours"}}}`), check: devopsEnvChecks.ID, want: Fail},
		"env checks unreadable":        {path: envChecks, answer: "403", check: devopsEnvChecks.ID, want: NotKnown},
		"env checks envs unreadable":   {path: envs, answer: "403", check: devopsEnvChecks.ID, want: NotKnown},
		"no envs checks":               {path: envs, answer: list(), check: devopsEnvChecks.ID, want: Nothing},
		"conn check approval":          {check: devopsConnectionChecks.ID, want: Pass},
		"conn check branch control":    {path: connChecks, answer: list(`{"id":31,"isDisabled":false,"type":{"id":"` + taskCheckType + `","name":"Task Check"},"settings":{"definitionRef":{"id":"` + branchControlTaskID + `","name":"evaluatebranchprotection"}}}`), check: devopsConnectionChecks.ID, want: Pass},
		"conn check required template": {path: connChecks, answer: list(`{"id":32,"isDisabled":false,"type":{"id":"` + extendsCheckType + `","name":"ExtendsCheck"}}`), check: devopsConnectionChecks.ID, want: Pass},
		"conn check empty":             {path: connChecks, answer: list(), check: devopsConnectionChecks.ID, want: Fail},
		"conn check disabled approval": {path: connChecks, answer: list(`{"id":33,"isDisabled":true,"type":{"id":"` + approvalCheckType + `","name":"Approval"}}`), check: devopsConnectionChecks.ID, want: Fail},
		"conn check exclusive lock":    {path: connChecks, answer: list(`{"id":34,"isDisabled":false,"type":{"id":"2ef31ad6-baa0-403a-8b45-2cbc9b4e5563","name":"ExclusiveLock"}}`), check: devopsConnectionChecks.ID, want: Fail},
		"conn checks unreadable":       {path: connChecks, answer: "403", check: devopsConnectionChecks.ID, want: NotKnown},
		"conn checks endpoints unread": {path: endpoints, answer: "403", check: devopsConnectionChecks.ID, want: NotKnown},
		"conn checks no endpoints":     {path: endpoints, answer: list(), check: devopsConnectionChecks.ID, want: Nothing},
		"queue self-hosted restricted": {check: devopsQueueOpen.ID, want: Pass},
		"queue self-hosted open":       {path: queueAllowed, answer: `{"allPipelines":{"authorized":true}}`, check: devopsQueueOpen.ID, want: Fail},
		"queue perms unreadable":       {path: queueAllowed, answer: "403", check: devopsQueueOpen.ID, want: NotKnown},
		"queue isHosted omitted":       {path: queues, answer: list(`{"id":9,"name":"Internal","pool":{"id":10,"name":"Internal"}}`), check: devopsQueueOpen.ID, want: NotKnown},
		"queues unreadable":            {path: queues, answer: "403", check: devopsQueueOpen.ID, want: NotKnown},
		"queues only hosted":           {path: queues, answer: list(`{"id":10,"name":"Azure Pipelines","pool":{"id":20,"name":"Azure Pipelines","isHosted":true}}`), check: devopsQueueOpen.ID, want: Nothing},
		"queue check approval":         {check: devopsQueueChecks.ID, want: Pass},
		"queue check branch control":   {path: queueChecks, answer: list(`{"id":61,"isDisabled":false,"type":{"id":"` + taskCheckType + `","name":"Task Check"},"settings":{"definitionRef":{"id":"` + branchControlTaskID + `","name":"evaluatebranchprotection"}}}`), check: devopsQueueChecks.ID, want: Pass},
		"queue check template":         {path: queueChecks, answer: list(`{"id":62,"isDisabled":false,"type":{"id":"` + extendsCheckType + `","name":"ExtendsCheck"}}`), check: devopsQueueChecks.ID, want: Pass},
		"queue check empty":            {path: queueChecks, answer: list(), check: devopsQueueChecks.ID, want: Fail},
		"queue check disabled":         {path: queueChecks, answer: list(`{"id":63,"isDisabled":true,"type":{"id":"` + approvalCheckType + `","name":"Approval"}}`), check: devopsQueueChecks.ID, want: Fail},
		"queue check lock only":        {path: queueChecks, answer: list(`{"id":64,"isDisabled":false,"type":{"id":"2ef31ad6-baa0-403a-8b45-2cbc9b4e5563","name":"ExclusiveLock"}}`), check: devopsQueueChecks.ID, want: Fail},
		"queue checks unreadable":      {path: queueChecks, answer: "403", check: devopsQueueChecks.ID, want: NotKnown},
		"queue checks isHosted omit":   {path: queues, answer: list(`{"id":9,"name":"Internal","pool":{"id":10,"name":"Internal"}}`), check: devopsQueueChecks.ID, want: NotKnown},
		"queue checks list unread":     {path: queues, answer: "403", check: devopsQueueChecks.ID, want: NotKnown},
		"queue checks only hosted":     {path: queues, answer: list(`{"id":10,"name":"Azure Pipelines","pool":{"id":20,"name":"Azure Pipelines","isHosted":true}}`), check: devopsQueueChecks.ID, want: Nothing},
		"forks are not built":          {check: devopsForks.ID, want: Pass},
		"forks get secrets":            {path: settings, answer: `{"buildsEnabledForForks":true,"enforceNoAccessToSecretsFromForks":false}`, check: devopsForks.ID, want: Fail},
		"forks get none":               {path: settings, answer: `{"buildsEnabledForForks":true,"enforceNoAccessToSecretsFromForks":true}`, check: devopsForks.ID, want: Pass},
		"each pipeline decides":        {path: settings, answer: `{"buildsEnabledForForks":true,"enforceNoAccessToSecretsFromForks":true,"forkProtectionEnabled":false}`, check: devopsForks.ID, want: NotKnown},
		"nobody knows about forks":     {path: settings, answer: `{}`, check: devopsForks.ID, want: NotKnown},
		"pipelines stay at home":       {check: devopsScope.ID, want: Pass},
		"releases do not":              {path: settings, answer: `{"enforceJobAuthScope":true,"enforceJobAuthScopeForReleases":false,"enforceReferencedRepoScopedToken":true}`, check: devopsScope.ID, want: Fail},
		"any variable can be set":      {path: settings, answer: `{"enforceSettableVar":false,"enableShellTasksArgsSanitizing":true}`, check: devopsInputs.ID, want: Fail},
		"the settings cannot be read":  {path: settings, answer: "403", check: devopsInputs.ID, want: NotKnown},
		"badges are private":           {path: settings, answer: `{"statusBadgesArePrivate":true}`, check: devopsBadges.ID, want: Pass},
		"badges are public":            {path: settings, answer: `{"statusBadgesArePrivate":false}`, check: devopsBadges.ID, want: Fail},
		"badges omitted":               {check: devopsBadges.ID, want: NotKnown},
		"badges null":                  {path: settings, answer: `{"statusBadgesArePrivate":null}`, check: devopsBadges.ID, want: NotKnown},
		"badges settings unreadable":   {path: settings, answer: "403", check: devopsBadges.ID, want: NotKnown},
		"classic pipelines disabled":   {path: settings, answer: `{"disableClassicBuildPipelineCreation":true,"disableClassicReleasePipelineCreation":true}`, check: devopsClassic.ID, want: Pass},
		"classic build allowed":        {path: settings, answer: `{"disableClassicBuildPipelineCreation":false,"disableClassicReleasePipelineCreation":true}`, check: devopsClassic.ID, want: Fail},
		"classic release allowed":      {path: settings, answer: `{"disableClassicBuildPipelineCreation":true,"disableClassicReleasePipelineCreation":false}`, check: devopsClassic.ID, want: Fail},
		"classic settings omitted":     {check: devopsClassic.ID, want: NotKnown},
		"classic release null":         {path: settings, answer: `{"disableClassicBuildPipelineCreation":true,"disableClassicReleasePipelineCreation":null}`, check: devopsClassic.ID, want: NotKnown},
		"classic settings unreadable":  {path: settings, answer: "403", check: devopsClassic.ID, want: NotKnown},
		"fork approval forks off":      {check: devopsForkApproval.ID, want: Pass},
		"fork approval all PR on":      {path: settings, answer: `{"buildsEnabledForForks":true,"forkProtectionEnabled":true,"isCommentRequiredForPullRequest":true,"requireCommentsForNonTeamMembersOnly":false,"requireCommentsForNonTeamMemberAndNonContributors":false}`, check: devopsForkApproval.ID, want: Pass},
		"fork approval non-team on":    {path: settings, answer: `{"buildsEnabledForForks":true,"forkProtectionEnabled":true,"isCommentRequiredForPullRequest":false,"requireCommentsForNonTeamMembersOnly":true,"requireCommentsForNonTeamMemberAndNonContributors":false}`, check: devopsForkApproval.ID, want: Pass},
		"fork approval non-contrib on": {path: settings, answer: `{"buildsEnabledForForks":true,"forkProtectionEnabled":true,"isCommentRequiredForPullRequest":false,"requireCommentsForNonTeamMembersOnly":false,"requireCommentsForNonTeamMemberAndNonContributors":true}`, check: devopsForkApproval.ID, want: Pass},
		"fork approval per-pipeline":   {path: settings, answer: `{"buildsEnabledForForks":true,"forkProtectionEnabled":false,"isCommentRequiredForPullRequest":false,"requireCommentsForNonTeamMembersOnly":true,"requireCommentsForNonTeamMemberAndNonContributors":false}`, check: devopsForkApproval.ID, want: NotKnown},
		"fork approval all false":      {path: settings, answer: `{"buildsEnabledForForks":true,"forkProtectionEnabled":true,"isCommentRequiredForPullRequest":false,"requireCommentsForNonTeamMembersOnly":false,"requireCommentsForNonTeamMemberAndNonContributors":false}`, check: devopsForkApproval.ID, want: Fail},
		"fork approval partial false":  {path: settings, answer: `{"buildsEnabledForForks":true,"forkProtectionEnabled":true,"isCommentRequiredForPullRequest":false,"requireCommentsForNonTeamMembersOnly":false}`, check: devopsForkApproval.ID, want: NotKnown},
		"fork approval omitted":        {path: settings, answer: `{"buildsEnabledForForks":true}`, check: devopsForkApproval.ID, want: NotKnown},
		"fork approval unreadable":     {path: settings, answer: "403", check: devopsForkApproval.ID, want: NotKnown},
		"secure file restricted":       {check: devopsSecureFileOpen.ID, want: Pass},
		"secure file open":             {path: secFileAllowed, answer: `{"allPipelines":{"authorized":true}}`, check: devopsSecureFileOpen.ID, want: Fail},
		"secure file perms unreadable": {path: secFileAllowed, answer: "403", check: devopsSecureFileOpen.ID, want: NotKnown},
		"secure files unreadable open": {path: secFiles, answer: "403", check: devopsSecureFileOpen.ID, want: NotKnown},
		"secure files empty open":      {path: secFiles, answer: list(), check: devopsSecureFileOpen.ID, want: Nothing},
		"secure file check approval":   {check: devopsSecureFileChecks.ID, want: Pass},
		"secure file check branch":     {path: secFileChecks, answer: list(`{"id":41,"isDisabled":false,"type":{"id":"` + taskCheckType + `","name":"Task Check"},"settings":{"definitionRef":{"id":"` + branchControlTaskID + `","name":"evaluatebranchprotection"}}}`), check: devopsSecureFileChecks.ID, want: Pass},
		"secure file check template":   {path: secFileChecks, answer: list(`{"id":42,"isDisabled":false,"type":{"id":"` + extendsCheckType + `","name":"ExtendsCheck"}}`), check: devopsSecureFileChecks.ID, want: Pass},
		"secure file check empty":      {path: secFileChecks, answer: list(), check: devopsSecureFileChecks.ID, want: Fail},
		"secure file check disabled":   {path: secFileChecks, answer: list(`{"id":43,"isDisabled":true,"type":{"id":"` + approvalCheckType + `","name":"Approval"}}`), check: devopsSecureFileChecks.ID, want: Fail},
		"secure file check lock only":  {path: secFileChecks, answer: list(`{"id":44,"isDisabled":false,"type":{"id":"2ef31ad6-baa0-403a-8b45-2cbc9b4e5563","name":"ExclusiveLock"}}`), check: devopsSecureFileChecks.ID, want: Fail},
		"secure file checks unread":    {path: secFileChecks, answer: "403", check: devopsSecureFileChecks.ID, want: NotKnown},
		"secure files unread checks":   {path: secFiles, answer: "403", check: devopsSecureFileChecks.ID, want: NotKnown},
		"secure files empty checks":    {path: secFiles, answer: list(), check: devopsSecureFileChecks.ID, want: Nothing},
	} {
		overrides := map[string]string{c.path: c.answer}
		for k, v := range c.extra {
			overrides[k] = v
		}
		snap, err := readDevOps(t.Context(), http.DefaultClient, organisation(t, overrides), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		got := result(t, snap, c.check)
		if got.Status != c.want {
			t.Errorf("%s: %+v", name, got)
		}
		for _, r := range got.Wrong {
			if strings.Contains(r.Note, "hunter2") {
				t.Error("the finding has the password in it")
			}
		}
	}
}

func TestAPasswordIsKnownByItsName(t *testing.T) {
	for name, want := range map[string]bool{
		"DB_PASSWORD": true, "DB_PASS": true, "adminPwd": true, "GITHUB_PAT": true, "STORAGE_ACCOUNT_KEY": true, "apiKey": true, "SonarToken": true, "ConnectionString": true, "client-secret": true,
		"KEYVAULT_SECRET_NAME": false, "PASSWORD_MIN_LENGTH": false, "token_url": false, "PATH": false, "compass": false, "region": false, "secretUri": false, "KEYBOARD": false,
	} {
		v := devopsVariables{}
		_ = json.Unmarshal([]byte(`{"variables":{"`+name+`":{"value":"x"}}}`), &v)
		if got := len(v.exposed()) == 1; got != want {
			t.Errorf("%s: %v", name, got)
		}
	}
}

// The second page starts where a header says.
func TestEveryPageIsRead(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("continuationToken") == "" {
			w.Header().Set("x-ms-continuationtoken", "a b&c")
			_, _ = fmt.Fprint(w, `{"value":[{"id":1,"name":"first"}]}`)
			return
		}
		if r.URL.Query().Get("continuationToken") != "a b&c" {
			t.Errorf("%s", r.URL)
		}
		_, _ = fmt.Fprint(w, `{"value":[{"id":2,"name":"second"}]}`)
	}))
	defer srv.Close()
	if got, err := every[devopsVariables](t.Context(), srv.Client(), srv.URL+"/x?api-version=7.1", nil); err != nil || len(got) != 2 {
		t.Errorf("%v, %+v", err, got)
	}
}

func TestAnOrganisationThatCannotBeReadIsNotSafe(t *testing.T) {
	for answer, says := range map[string]string{`{"value":[]}`: "cannot see any project", "203": "did not accept the sign-in", "302": "did not accept the sign-in", "404": "does not exist"} {
		if _, err := readDevOps(t.Context(), NewConnector(nil, Config{}).client, organisation(t, map[string]string{"/agency/_apis/projects": answer}), time.Now()); err == nil || !strings.Contains(err.Error(), says) {
			t.Errorf("%s: %v", answer, err)
		}
	}
}

func TestDevOpsPermissionAndCheckErrorsRecordDiagnosticNote(t *testing.T) {
	for name, tc := range map[string]struct {
		path, status, check, wantPrefix string
	}{
		"connection permissions 403": {"~pipelines/pipelinepermissions/endpoint/e1", "403", devopsConnections.ID, "Pipeline permissions could not be read:"},
		"connection checks 500":      {"~pipelines/checks/configurations?endpoint", "500", devopsConnectionChecks.ID, "Approvals and checks could not be read:"},
		"variable group perms 403":   {"~pipelines/pipelinepermissions/variablegroup/3", "403", devopsVariablesOpen.ID, "Pipeline permissions could not be read:"},
		"variable group checks 403":  {"~pipelines/checks/configurations?variablegroup", "403", devopsVariablesChecks.ID, "Approvals and checks could not be read:"},
		"environment perms 500":      {"~pipelines/pipelinepermissions/environment/7", "500", devopsEnvOpen.ID, "Pipeline permissions could not be read:"},
		"environment checks 403":     {"~pipelines/checks/configurations?environment", "403", devopsEnvChecks.ID, "Approvals and checks could not be read:"},
		"queue perms 403":            {"~pipelines/pipelinepermissions/queue/9", "403", devopsQueueOpen.ID, "Pipeline permissions could not be read:"},
		"queue checks 500":           {"~pipelines/checks/configurations?queue", "500", devopsQueueChecks.ID, "Approvals and checks could not be read:"},
		"secure file perms 403":      {"~pipelines/pipelinepermissions/securefile/sf1", "403", devopsSecureFileOpen.ID, "Pipeline permissions could not be read:"},
		"secure file checks 500":     {"~pipelines/checks/configurations?securefile", "500", devopsSecureFileChecks.ID, "Approvals and checks could not be read:"},
	} {
		t.Run(name, func(t *testing.T) {
			overrides := map[string]string{tc.path: tc.status}
			if tc.check == devopsVariablesOpen.ID || tc.check == devopsVariablesChecks.ID {
				overrides["~distributedtask/variablegroups"] = `{"value":[{"id":3,"name":"g","variables":{}}]}`
			}
			snap, err := readDevOps(t.Context(), http.DefaultClient, organisation(t, overrides), time.Now())
			if err != nil {
				t.Fatal(err)
			}
			got := result(t, snap, tc.check)
			if got.Status != NotKnown || len(got.Unsure) == 0 {
				t.Fatalf("got %+v, want not_assessed with Unsure entry", got)
			}
			note := got.Unsure[0].Note
			if !strings.HasPrefix(note, tc.wantPrefix) {
				t.Errorf("note = %q, want prefix %q", note, tc.wantPrefix)
			}
			if strings.Contains(note, "Bearer ") || strings.Contains(note, "\u2014") {
				t.Errorf("note leaked token or contained em dash: %q", note)
			}
		})
	}
}
