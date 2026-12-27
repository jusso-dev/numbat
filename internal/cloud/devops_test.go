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
		"/agency/_apis/projects":                         `{"value":[{"id":"p1","name":"Portal","state":"wellFormed","visibility":"private"}]}`,
		in + "build/generalsettings":                     `{"enforceJobAuthScope":true,"enforceJobAuthScopeForReleases":true,"enforceReferencedRepoScopedToken":true,"enforceSettableVar":true,"enableShellTasksArgsSanitizing":true,"buildsEnabledForForks":false}`,
		in + "serviceendpoint/endpoints":                 `{"value":[{"id":"e1","name":"Production","type":"azurerm","authorization":{"scheme":"WorkloadIdentityFederation"}}]}`,
		in + "distributedtask/variablegroups":            `{"value":[]}`,
		in + "git/repositories":                          `{"value":[{"id":"r1","name":"portal","defaultBranch":"refs/heads/main"},{"id":"r2","name":"empty"},{"id":"r3","name":"old","defaultBranch":"refs/heads/main","isDisabled":true}]}`,
		in + "policy/configurations":                     `{"value":[` + reviewers(`{"refName":"refs/heads/main","matchKind":"Exact","repositoryId":"r1"}`, "") + `]}`,
		in + "pipelines/pipelinepermissions/endpoint/e1": `{"resource":{"type":"endpoint","id":"e1"},"pipelines":[{"id":6,"authorized":true}]}`,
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
		answer, ok := base[r.URL.Path]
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
	const settings, policies, endpoints, variables, allowed = "~build/generalsettings", "~policy/configurations", "~serviceendpoint/endpoints", "~distributedtask/variablegroups", "~pipelines/pipelinepermissions/endpoint/e1"
	list := func(items ...string) string { return `{"value":[` + strings.Join(items, ",") + `]}` }
	main := `{"refName":"refs/heads/main","matchKind":"Exact","repositoryId":"r1"}`
	for name, c := range map[string]struct{ path, answer, check, want string }{
		"private":                      {"", "", devopsPublic.ID, Pass},
		"public":                       {"/agency/_apis/projects", list(`{"id":"p1","name":"Portal","visibility":"public"}`), devopsPublic.ID, Fail},
		"it does not say":              {"/agency/_apis/projects", list(`{"id":"p1","name":"Portal"}`), devopsPublic.ID, NotKnown},
		"unrecognised visibility":      {"/agency/_apis/projects", list(`{"id":"p1","name":"Portal","visibility":"enterprise"}`), devopsPublic.ID, NotKnown},
		"reviewed":                     {"", "", devopsReview.ID, Pass},
		"nothing is listed":            {"~git/repositories", list(), devopsReview.ID, NotKnown},
		"the last pusher approves":     {"", "", devopsLastPush.ID, Fail},
		"the last pusher does not":     {policies, list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"blockLastPusherVote":true`, 1)), devopsLastPush.ID, Pass},
		"two people approve":           {policies, list(strings.Replace(reviewers(main, ""), `"minimumApproverCount":1`, `"minimumApproverCount":2`, 1)), devopsLastPush.ID, Pass},
		"there are no reviewers":       {policies, list(), devopsLastPush.ID, Nothing},
		"reset votes enabled":          {policies, list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":true`, 1)), devopsResetVotes.ID, Pass},
		"reset votes disabled":         {policies, list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":false`, 1)), devopsResetVotes.ID, Fail},
		"reset votes omitted":          {"", "", devopsResetVotes.ID, NotKnown},
		"reset votes null":             {policies, list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":null`, 1)), devopsResetVotes.ID, NotKnown},
		"reset votes no reviewers":     {policies, list(), devopsResetVotes.ID, Nothing},
		"reset votes unreadable":       {policies, "403", devopsResetVotes.ID, NotKnown},
		"reset votes mixed true false": {policies, list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":true`, 1), strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":false`, 1)), devopsResetVotes.ID, Fail},
		"reset votes mixed true nil":   {policies, list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":true`, 1), reviewers(main, "")), devopsResetVotes.ID, NotKnown},
		"reset votes mixed false nil":  {policies, list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":false,"resetOnSourcePush":false`, 1), reviewers(main, "")), devopsResetVotes.ID, Fail},
		"comments blocking passes":     {policies, list(reviewers(main, ""), comments(true, true, false, main)), devopsComments.ID, Pass},
		"comments default branch pass": {policies, list(reviewers(main, ""), comments(true, true, false, `{"refName":null,"matchKind":"DefaultBranch","repositoryId":null}`)), devopsComments.ID, Pass},
		"comments missing fails":       {"", "", devopsComments.ID, Fail},
		"comments non-blocking fails":  {policies, list(reviewers(main, ""), comments(true, false, false, main)), devopsComments.ID, Fail},
		"comments disabled fails":      {policies, list(reviewers(main, ""), comments(false, true, false, main)), devopsComments.ID, Fail},
		"comments deleted fails":       {policies, list(reviewers(main, ""), comments(true, true, true, main)), devopsComments.ID, Fail},
		"comments wrong branch fails":  {policies, list(reviewers(main, ""), comments(true, true, false, `{"refName":"refs/heads/release","matchKind":"Exact","repositoryId":"r1"}`)), devopsComments.ID, Fail},
		"comments no reviewers":        {policies, list(comments(true, true, false, main)), devopsComments.ID, Nothing},
		"comments unreadable":          {policies, "403", devopsComments.ID, NotKnown},
		"build blocking passes":        {policies, list(buildPolicy(true, true, false, 12, main)), devopsBuild.ID, Pass},
		"build default branch passes":  {policies, list(buildPolicy(true, true, false, 12, `{"refName":null,"matchKind":"DefaultBranch","repositoryId":null}`)), devopsBuild.ID, Pass},
		"build prefix passes":          {policies, list(buildPolicy(true, true, false, 12, `{"refName":"refs/heads/","matchKind":"Prefix","repositoryId":"r1"}`)), devopsBuild.ID, Pass},
		"build missing fails":          {"", "", devopsBuild.ID, Fail},
		"build non-blocking fails":     {policies, list(buildPolicy(true, false, false, 12, main)), devopsBuild.ID, Fail},
		"build disabled fails":         {policies, list(buildPolicy(false, true, false, 12, main)), devopsBuild.ID, Fail},
		"build deleted fails":          {policies, list(buildPolicy(true, true, true, 12, main)), devopsBuild.ID, Fail},
		"build wrong branch fails":     {policies, list(buildPolicy(true, true, false, 12, `{"refName":"refs/heads/release","matchKind":"Exact","repositoryId":"r1"}`)), devopsBuild.ID, Fail},
		"build zero definition fails":  {policies, list(buildPolicy(true, true, false, 0, main)), devopsBuild.ID, Fail},
		"build unreadable":             {policies, "403", devopsBuild.ID, NotKnown},
		"no policy":                    {policies, list(), devopsReview.ID, Fail},
		"for all repositories":         {policies, list(reviewers(`{"refName":"refs/heads/main","matchKind":"Exact","repositoryId":null}`, "")), devopsReview.ID, Pass},
		"for default branches":         {policies, list(reviewers(`{"refName":null,"matchKind":"DefaultBranch","repositoryId":null}`, "")), devopsReview.ID, Pass},
		"for a prefix":                 {policies, list(reviewers(`{"refName":"refs/heads/","matchKind":"Prefix","repositoryId":"r1"}`, "")), devopsReview.ID, Pass},
		"for another branch":           {policies, list(reviewers(`{"refName":"refs/heads/release","matchKind":"Exact","repositoryId":"r1"}`, "")), devopsReview.ID, Fail},
		"for another repository":       {policies, list(reviewers(`{"refName":"refs/heads/main","matchKind":"Exact","repositoryId":"r9"}`, "")), devopsReview.ID, Fail},
		"it only warns":                {policies, list(strings.Replace(reviewers(main, ""), `"isBlocking":true`, `"isBlocking":false`, 1)), devopsReview.ID, Fail},
		"it is off":                    {policies, list(strings.Replace(reviewers(main, ""), `"isEnabled":true`, `"isEnabled":false`, 1)), devopsReview.ID, Fail},
		"people approve their own":     {policies, list(strings.Replace(reviewers(main, ""), `"creatorVoteCounts":false`, `"creatorVoteCounts":true`, 1)), devopsReview.ID, Fail},
		"another kind of policy":       {policies, list(strings.Replace(reviewers(main, ""), reviewersPolicy, "other", 1)), devopsReview.ID, Fail},
		"policies cannot be read":      {policies, "403", devopsReview.ID, NotKnown},
		"some pipelines":               {"", "", devopsConnections.ID, Pass},
		"every pipeline":               {allowed, `{"allPipelines":{"authorized":true}}`, devopsConnections.ID, Fail},
		"nobody may say":               {allowed, "403", devopsConnections.ID, NotKnown},
		"connections cannot be read":   {endpoints, "403", devopsConnections.ID, NotKnown},
		"no connections":               {endpoints, list(), devopsConnections.ID, Nothing},
		"no secret":                    {"", "", devopsSecrets.ID, Pass},
		"a stored secret":              {endpoints, list(`{"id":"e1","name":"P","type":"azurerm","authorization":{"scheme":"ServicePrincipal"}}`), devopsSecrets.ID, Fail},
		"a secret for something else":  {endpoints, list(`{"id":"e1","name":"P","type":"npm","authorization":{"scheme":"Token"}}`), devopsSecrets.ID, Nothing},
		"a password in sight":          {variables, list(`{"id":3,"name":"g","variables":{"DB_PASSWORD":{"value":"hunter2"},"region":{"value":"au"}}}`), devopsOpenSecrets.ID, Fail},
		"a password that is locked":    {variables, list(`{"id":3,"name":"g","variables":{"DB_PASSWORD":{"value":null,"isSecret":true},"token_url":{"value":"x"}}}`), devopsOpenSecrets.ID, Pass},
		"a password from elsewhere":    {variables, list(`{"id":3,"name":"g","variables":{"DB_PASSWORD":{"value":"$(vaultPassword)"}}}`), devopsOpenSecrets.ID, Pass},
		"forks are not built":          {"", "", devopsForks.ID, Pass},
		"forks get secrets":            {settings, `{"buildsEnabledForForks":true,"enforceNoAccessToSecretsFromForks":false}`, devopsForks.ID, Fail},
		"forks get none":               {settings, `{"buildsEnabledForForks":true,"enforceNoAccessToSecretsFromForks":true}`, devopsForks.ID, Pass},
		"each pipeline decides":        {settings, `{"buildsEnabledForForks":true,"enforceNoAccessToSecretsFromForks":true,"forkProtectionEnabled":false}`, devopsForks.ID, NotKnown},
		"nobody knows about forks":     {settings, `{}`, devopsForks.ID, NotKnown},
		"pipelines stay at home":       {"", "", devopsScope.ID, Pass},
		"releases do not":              {settings, `{"enforceJobAuthScope":true,"enforceJobAuthScopeForReleases":false,"enforceReferencedRepoScopedToken":true}`, devopsScope.ID, Fail},
		"any variable can be set":      {settings, `{"enforceSettableVar":false,"enableShellTasksArgsSanitizing":true}`, devopsInputs.ID, Fail},
		"the settings cannot be read":  {settings, "403", devopsInputs.ID, NotKnown},
		"badges are private":           {settings, `{"statusBadgesArePrivate":true}`, devopsBadges.ID, Pass},
		"badges are public":            {settings, `{"statusBadgesArePrivate":false}`, devopsBadges.ID, Fail},
		"badges omitted":               {"", "", devopsBadges.ID, NotKnown},
		"badges null":                  {settings, `{"statusBadgesArePrivate":null}`, devopsBadges.ID, NotKnown},
		"badges settings unreadable":   {settings, "403", devopsBadges.ID, NotKnown},
		"classic pipelines disabled":   {settings, `{"disableClassicBuildPipelineCreation":true,"disableClassicReleasePipelineCreation":true}`, devopsClassic.ID, Pass},
		"classic build allowed":        {settings, `{"disableClassicBuildPipelineCreation":false,"disableClassicReleasePipelineCreation":true}`, devopsClassic.ID, Fail},
		"classic release allowed":      {settings, `{"disableClassicBuildPipelineCreation":true,"disableClassicReleasePipelineCreation":false}`, devopsClassic.ID, Fail},
		"classic settings omitted":     {"", "", devopsClassic.ID, NotKnown},
		"classic release null":         {settings, `{"disableClassicBuildPipelineCreation":true,"disableClassicReleasePipelineCreation":null}`, devopsClassic.ID, NotKnown},
		"classic settings unreadable":  {settings, "403", devopsClassic.ID, NotKnown},
		"fork approval forks off":      {"", "", devopsForkApproval.ID, Pass},
		"fork approval all PR on":      {settings, `{"buildsEnabledForForks":true,"forkProtectionEnabled":true,"isCommentRequiredForPullRequest":true,"requireCommentsForNonTeamMembersOnly":false,"requireCommentsForNonTeamMemberAndNonContributors":false}`, devopsForkApproval.ID, Pass},
		"fork approval non-team on":    {settings, `{"buildsEnabledForForks":true,"forkProtectionEnabled":true,"isCommentRequiredForPullRequest":false,"requireCommentsForNonTeamMembersOnly":true,"requireCommentsForNonTeamMemberAndNonContributors":false}`, devopsForkApproval.ID, Pass},
		"fork approval non-contrib on": {settings, `{"buildsEnabledForForks":true,"forkProtectionEnabled":true,"isCommentRequiredForPullRequest":false,"requireCommentsForNonTeamMembersOnly":false,"requireCommentsForNonTeamMemberAndNonContributors":true}`, devopsForkApproval.ID, Pass},
		"fork approval per-pipeline":   {settings, `{"buildsEnabledForForks":true,"forkProtectionEnabled":false,"isCommentRequiredForPullRequest":false,"requireCommentsForNonTeamMembersOnly":true,"requireCommentsForNonTeamMemberAndNonContributors":false}`, devopsForkApproval.ID, NotKnown},
		"fork approval all false":      {settings, `{"buildsEnabledForForks":true,"forkProtectionEnabled":true,"isCommentRequiredForPullRequest":false,"requireCommentsForNonTeamMembersOnly":false,"requireCommentsForNonTeamMemberAndNonContributors":false}`, devopsForkApproval.ID, Fail},
		"fork approval partial false":  {settings, `{"buildsEnabledForForks":true,"forkProtectionEnabled":true,"isCommentRequiredForPullRequest":false,"requireCommentsForNonTeamMembersOnly":false}`, devopsForkApproval.ID, NotKnown},
		"fork approval omitted":        {settings, `{"buildsEnabledForForks":true}`, devopsForkApproval.ID, NotKnown},
		"fork approval unreadable":     {settings, "403", devopsForkApproval.ID, NotKnown},
	} {
		snap, err := readDevOps(t.Context(), http.DefaultClient, organisation(t, map[string]string{c.path: c.answer}), time.Now())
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
