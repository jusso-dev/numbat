package cloud

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jusso-dev/numbat/internal/store"
)

// fakeAzure answers Resource Graph queries by the kind of resource that they ask for.
type fakeAzure struct {
	*httptest.Server
	rows  map[string]string // the kind of resource, and its rows as JSON
	fails map[string]int    // the kind of resource, and the HTTP status instead
	asked []string
}

func newFakeAzure(t *testing.T) *fakeAzure {
	t.Helper()
	retryAfter = time.Millisecond
	f := &fakeAzure{rows: map[string]string{"microsoft.resources/subscriptions": `{"id":"/subscriptions/s1","name":"Production","subscription":"s1","parents":[{"name":"team"},{"name":"root"}]}`}, fails: map[string]int{}}
	f.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/oauth2/v2.0/token") {
			_ = r.ParseForm()
			if r.Form.Get("client_secret") != "right" || r.Form.Get("scope") != "https://management.azure.com/.default" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_, _ = fmt.Fprint(w, `{"access_token":"t"}`)
			return
		}
		if r.Method != http.MethodPost || r.URL.Path != "/providers/Microsoft.ResourceGraph/resources" || r.Header.Get("Authorization") != "Bearer t" {
			t.Errorf("%s %s is not a question to Resource Graph", r.Method, r.URL)
		}
		var body struct {
			Query   string `json:"query"`
			Options struct {
				Skip  string `json:"$skipToken"`
				Scope string `json:"authorizationScopeFilter"`
			} `json:"options"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f.asked = append(f.asked, body.Query)
		if body.Options.Scope != "AtScopeAboveAndBelow" {
			t.Error("owners of a management group are left out")
		}
		for kind, status := range f.fails {
			if strings.Contains(body.Query, "'"+kind+"'") {
				w.WriteHeader(status)
				_, _ = fmt.Fprint(w, `{"error":{"message":"no"}}`)
				return
			}
		}
		for kind, rows := range f.rows {
			if !strings.Contains(body.Query, "'"+kind+"'") {
				continue
			}
			first, rest, more := strings.Cut(rows, "\n") // each line is a page
			if body.Options.Skip != "" {
				first, more = rest, false
			}
			skip := ""
			if more {
				skip = `,"$skipToken":"next"`
			}
			_, _ = fmt.Fprintf(w, `{"resultTruncated":"%v","data":[%s]%s}`, more, first, skip)
			return
		}
		_, _ = fmt.Fprint(w, `{"resultTruncated":"false","data":[]}`)
	}))
	t.Cleanup(f.Close)
	return f
}

func (f *fakeAzure) read(t *testing.T, secret string) (*Snapshot, error) {
	t.Helper()
	ask, err := AzureConfig{TenantID: "t", ClientID: "c", ClientSecret: secret, AuthorityURL: f.URL, ManagementURL: f.URL}.querier(t.Context(), f.Client())
	if err != nil {
		return nil, err
	}
	return readAzure(t.Context(), ask, time.Now())
}

func result(t *testing.T, s *Snapshot, id string) Finding {
	t.Helper()
	i := slices.IndexFunc(s.Findings, func(f Finding) bool { return f.ID == id })
	if i < 0 {
		t.Fatalf("there is no %s", id)
	}
	return s.Findings[i]
}

func TestEachAzureSettingIsJudgedByWhatItSays(t *testing.T) {
	const at = `"id":"i","name":"n","group":"rg","subscription":"s1"`
	rules := func(rules ...string) string { return `,"used":true,"rules":[` + strings.Join(rules, ",") + `]` }
	rule := func(access string, priority int, source, port, more string) string {
		return fmt.Sprintf(`{"name":"r%d","properties":{"access":%q,"direction":"Inbound","protocol":"Tcp","priority":%d,"sourceAddressPrefix":%q,"destinationPortRange":%q%s}}`, priority, access, priority, source, port, more)
	}
	const storage, vms, disks, groups, nics, vaults, sql, ossdb, cosmos, redis, messaging, registries, aks, containerApps, web, automation = "microsoft.storage/storageaccounts", "microsoft.compute/virtualmachines", "microsoft.compute/disks", "microsoft.network/networksecuritygroups", "microsoft.network/networkinterfaces", "microsoft.keyvault/vaults", "microsoft.sql/servers", "microsoft.dbforpostgresql/flexibleservers", "microsoft.documentdb/databaseaccounts", "microsoft.cache/redis", "microsoft.servicebus/namespaces", "microsoft.containerregistry/registries", "microsoft.containerservice/managedclusters", "microsoft.app/containerapps", "microsoft.web/sites", "microsoft.automation/automationaccounts"
	for name, c := range map[string]struct{ kind, row, check, want string }{
		"anonymous access is allowed":            {storage, `,"public":true`, storagePublic.ID, Fail},
		"it is not":                              {storage, `,"public":false`, storagePublic.ID, Pass},
		"an old account does not say":            {storage, `,"public":null`, storagePublic.ID, NotKnown},
		"plain connections":                      {storage, `,"https":false`, storageHTTPS.ID, Fail},
		"storage TLS 1.2 passes":                 {storage, `,"tls":"TLS1_2"`, storageTLS.ID, Pass},
		"storage TLS 1.3 passes":                 {storage, `,"tls":"TLS1_3"`, storageTLS.ID, Pass},
		"storage TLS 1.0 fails":                  {storage, `,"tls":"TLS1_0"`, storageTLS.ID, Fail},
		"storage TLS 1.1 fails":                  {storage, `,"tls":"TLS1_1"`, storageTLS.ID, Fail},
		"storage TLS empty is unknown":           {storage, `,"tls":""`, storageTLS.ID, NotKnown},
		"storage TLS unrecognised is unknown":    {storage, `,"tls":"TLS1_4"`, storageTLS.ID, NotKnown},
		"storage TLS omitted is unknown":         {storage, ``, storageTLS.ID, NotKnown},
		"every network":                          {storage, `,"network":"Enabled","fallback":"Allow"`, storageNetwork.ID, Fail},
		"every network, by default":              {storage, `,"network":"","fallback":"Allow"`, storageNetwork.ID, Fail},
		"some networks":                          {storage, `,"network":"Enabled","fallback":"Deny"`, storageNetwork.ID, Pass},
		"no network":                             {storage, `,"network":"Disabled","fallback":"Allow"`, storageNetwork.ID, Pass},
		"keys work unless it says no":            {storage, ``, storageKeys.ID, Fail},
		"keys do not work":                       {storage, `,"keys":false`, storageKeys.ID, Pass},
		"storage cross-tenant disabled passes":   {storage, `,"crossTenant":false`, storageCrossTenant.ID, Pass},
		"storage cross-tenant enabled fails":     {storage, `,"crossTenant":true`, storageCrossTenant.ID, Fail},
		"storage cross-tenant null is unknown":   {storage, `,"crossTenant":null`, storageCrossTenant.ID, NotKnown},
		"storage cross-tenant omitted is unsure": {storage, ``, storageCrossTenant.ID, NotKnown},
		"disk DenyAll passes":                    {disks, `,"netPolicy":"DenyAll"`, diskPublic.ID, Pass},
		"disk AllowPrivate passes":               {disks, `,"netPolicy":"AllowPrivate"`, diskPublic.ID, Pass},
		"disk AllowAll fails":                    {disks, `,"netPolicy":"AllowAll"`, diskPublic.ID, Fail},
		"disk netPolicy empty is unknown":        {disks, `,"netPolicy":""`, diskPublic.ID, NotKnown},
		"disk netPolicy unknown is not known":    {disks, `,"netPolicy":"Custom"`, diskPublic.ID, NotKnown},
		"disk netPolicy omitted is unknown":      {disks, ``, diskPublic.ID, NotKnown},
		"vm host encryption enabled passes":      {vms, `,"hostEncryption":true`, vmEncryptionAtHost.ID, Pass},
		"vm host encryption disabled fails":      {vms, `,"hostEncryption":false`, vmEncryptionAtHost.ID, Fail},
		"vm host encryption null is unknown":     {vms, `,"hostEncryption":null`, vmEncryptionAtHost.ID, NotKnown},
		"vm host encryption omitted is unknown":  {vms, ``, vmEncryptionAtHost.ID, NotKnown},
		"vm trusted launch both enabled passes":  {vms, `,"securityType":"TrustedLaunch","secureBoot":true,"vTpm":true`, vmTrustedLaunch.ID, Pass},
		"vm confidential both enabled passes":    {vms, `,"securityType":"ConfidentialVM","secureBoot":true,"vTpm":true`, vmTrustedLaunch.ID, Pass},
		"vm standard security type fails":        {vms, `,"securityType":"Standard"`, vmTrustedLaunch.ID, Fail},
		"vm trusted launch no secure boot fails": {vms, `,"securityType":"TrustedLaunch","secureBoot":false,"vTpm":true`, vmTrustedLaunch.ID, Fail},
		"vm trusted launch no vtpm fails":        {vms, `,"securityType":"TrustedLaunch","secureBoot":true,"vTpm":false`, vmTrustedLaunch.ID, Fail},
		"vm trusted launch off beats nil":        {vms, `,"securityType":"TrustedLaunch","secureBoot":false,"vTpm":null`, vmTrustedLaunch.ID, Fail},
		"vm trusted launch nil vtpm unknown":     {vms, `,"securityType":"TrustedLaunch","secureBoot":true,"vTpm":null`, vmTrustedLaunch.ID, NotKnown},
		"vm trusted launch omitted is unknown":   {vms, ``, vmTrustedLaunch.ID, NotKnown},
		"vm unknown security type is unknown":    {vms, `,"securityType":"FutureType"`, vmTrustedLaunch.ID, NotKnown},
		"Remote Desktop for all":                 {groups, rules(rule("Allow", 100, "*", "3389", "")), remoteAccess.ID, Fail},
		"in a range":                             {groups, rules(rule("Allow", 100, "Internet", "3000-4000", "")), remoteAccess.ID, Fail},
		"in a list":                              {groups, rules(rule("Allow", 100, "", "", `,"sourceAddressPrefixes":["10.0.0.0/8","0.0.0.0/0"],"destinationPortRanges":["443","22"]`)), remoteAccess.ID, Fail},
		"for one address":                        {groups, rules(rule("Allow", 100, "203.0.113.7", "3389", "")), remoteAccess.ID, Pass},
		"blocked before it is allowed":           {groups, rules(rule("Allow", 200, "*", "*", ""), rule("Deny", 100, "Internet", "3389", ""), rule("Deny", 110, "*", "22", ""), rule("Deny", 120, "*", "5985-5986", "")), remoteAccess.ID, Pass},
		"allowed before it is blocked":           {groups, rules(rule("Allow", 100, "*", "3389", ""), rule("Deny", 200, "*", "*", "")), remoteAccess.ID, Fail},
		"only one address is blocked":            {groups, rules(rule("Deny", 100, "203.0.113.7", "3389", ""), rule("Allow", 200, "*", "3389", "")), remoteAccess.ID, Fail},
		"blocked for one computer":               {groups, rules(rule("Deny", 100, "*", "3389", `,"destinationAddressPrefix":"10.0.0.5"`), rule("Allow", 200, "*", "3389", `,"destinationAddressPrefix":"*"`)), remoteAccess.ID, Fail},
		"blocked for all computers":              {groups, rules(rule("Deny", 100, "*", "3389", `,"destinationAddressPrefix":"*","sourcePortRange":"*"`), rule("Allow", 200, "*", "3389", `,"destinationAddressPrefix":"*"`)), remoteAccess.ID, Pass},
		"blocked for one group":                  {groups, rules(rule("Deny", 100, "*", "3389", `,"destinationApplicationSecurityGroups":[{"id":"asg"}]`), rule("Allow", 200, "*", "3389", "")), remoteAccess.ID, Fail},
		"blocked for one source port":            {groups, rules(rule("Deny", 100, "*", "3389", `,"sourcePortRange":"1234"`), rule("Allow", 200, "*", "3389", "")), remoteAccess.ID, Fail},
		"only IPv6 is blocked":                   {groups, rules(rule("Deny", 100, "::/0", "3389", ""), rule("Allow", 200, "0.0.0.0/0", "3389", "")), remoteAccess.ID, Fail},
		"both halves of the internet":            {groups, rules(rule("Allow", 100, "", "3389", `,"sourceAddressPrefixes":["0.0.0.0/1","128.0.0.0/1"]`)), remoteAccess.ID, Fail},
		"anybody who rents a computer":           {groups, rules(rule("Allow", 100, "AzureCloud", "22", "")), remoteAccess.ID, Fail},
		"inside the network":                     {groups, rules(rule("Allow", 100, "VirtualNetwork", "22", ""), rule("Allow", 110, "10.0.0.0/8", "22", "")), remoteAccess.ID, Pass},
		"only the web":                           {groups, rules(rule("Allow", 100, "*", "443", "")), remoteAccess.ID, Pass},
		"UDP is something else":                  {groups, `,"used":true,"rules":[{"name":"u","properties":{"access":"Allow","direction":"Inbound","protocol":"Udp","priority":1,"sourceAddressPrefix":"*","destinationPortRange":"*"}}]`, remoteAccess.ID, Pass},
		"going out":                              {groups, `,"used":true,"rules":[{"name":"o","properties":{"access":"Allow","direction":"Outbound","protocol":"*","priority":1,"sourceAddressPrefix":"*","destinationPortRange":"*"}}]`, remoteAccess.ID, Pass},
		"nothing uses it":                        {groups, `,"used":false,"rules":[` + rule("Allow", 100, "*", "*", "") + `]`, remoteAccess.ID, Pass},
		"a database for all":                     {groups, rules(rule("Allow", 100, "0.0.0.0/0", "5432", "")), databasePorts.ID, Fail},
		"secrets can be lost":                    {vaults, `,"purge":null`, vaultPurge.ID, Fail},
		"vault RBAC enabled passes":              {vaults, `,"rbac":true`, vaultRBAC.ID, Pass},
		"vault RBAC disabled fails":              {vaults, `,"rbac":false`, vaultRBAC.ID, Fail},
		"vault RBAC missing is unknown":          {vaults, `,"rbac":null`, vaultRBAC.ID, NotKnown},
		"vault RBAC omitted is unknown":          {vaults, ``, vaultRBAC.ID, NotKnown},
		"vault soft delete enabled passes":       {vaults, `,"softDelete":true`, vaultSoftDelete.ID, Pass},
		"vault soft delete disabled fails":       {vaults, `,"softDelete":false`, vaultSoftDelete.ID, Fail},
		"vault soft delete null is unknown":      {vaults, `,"softDelete":null`, vaultSoftDelete.ID, NotKnown},
		"vault soft delete omitted is unknown":   {vaults, ``, vaultSoftDelete.ID, NotKnown},
		"ossdb network Disabled passes":          {ossdb, `,"network":"Disabled"`, ossDBNetwork.ID, Pass},
		"ossdb network Enabled fails":            {ossdb, `,"network":"Enabled"`, ossDBNetwork.ID, Fail},
		"ossdb network empty is unknown":         {ossdb, `,"network":""`, ossDBNetwork.ID, NotKnown},
		"ossdb network unrecognised is unknown":  {ossdb, `,"network":"Custom"`, ossDBNetwork.ID, NotKnown},
		"ossdb network omitted is unknown":       {ossdb, ``, ossDBNetwork.ID, NotKnown},
		"cosmos network Disabled passes":         {cosmos, `,"network":"Disabled"`, cosmosNetwork.ID, Pass},
		"cosmos network perimeter passes":        {cosmos, `,"network":"SecuredByPerimeter"`, cosmosNetwork.ID, Pass},
		"cosmos network Enabled fails":           {cosmos, `,"network":"Enabled"`, cosmosNetwork.ID, Fail},
		"cosmos network empty is unknown":        {cosmos, `,"network":""`, cosmosNetwork.ID, NotKnown},
		"cosmos network unrecognised is unknown": {cosmos, `,"network":"Other"`, cosmosNetwork.ID, NotKnown},
		"cosmos network omitted is unknown":      {cosmos, ``, cosmosNetwork.ID, NotKnown},
		"cosmos keys disabled passes":            {cosmos, `,"disableLocalAuth":true`, cosmosKeys.ID, Pass},
		"cosmos keys enabled fails":              {cosmos, `,"disableLocalAuth":false`, cosmosKeys.ID, Fail},
		"cosmos keys null is unknown":            {cosmos, `,"disableLocalAuth":null`, cosmosKeys.ID, NotKnown},
		"cosmos keys omitted is unknown":         {cosmos, ``, cosmosKeys.ID, NotKnown},
		"redis ssl port closed passes":           {redis, `,"nonSSL":false`, redisSSL.ID, Pass},
		"redis ssl port open fails":              {redis, `,"nonSSL":true`, redisSSL.ID, Fail},
		"redis ssl port omitted is unknown":      {redis, ``, redisSSL.ID, NotKnown},
		"redis TLS 1.2 passes":                   {redis, `,"tls":"1.2"`, redisTLS.ID, Pass},
		"redis TLS 1.0 fails":                    {redis, `,"tls":"1.0"`, redisTLS.ID, Fail},
		"redis TLS omitted is unknown":           {redis, ``, redisTLS.ID, NotKnown},
		"redis network Disabled passes":          {redis, `,"network":"Disabled"`, redisNetwork.ID, Pass},
		"redis network Enabled fails":            {redis, `,"network":"Enabled"`, redisNetwork.ID, Fail},
		"redis network omitted is unknown":       {redis, ``, redisNetwork.ID, NotKnown},
		"messaging auth disabled passes":         {messaging, `,"disableLocalAuth":true`, messagingAuth.ID, Pass},
		"messaging auth enabled fails":           {messaging, `,"disableLocalAuth":false`, messagingAuth.ID, Fail},
		"messaging auth null is unknown":         {messaging, `,"disableLocalAuth":null`, messagingAuth.ID, NotKnown},
		"messaging auth omitted is unknown":      {messaging, ``, messagingAuth.ID, NotKnown},
		"messaging TLS 1.2 passes":               {messaging, `,"tls":"1.2"`, messagingTLS.ID, Pass},
		"messaging TLS 1.3 passes":               {messaging, `,"tls":"1.3"`, messagingTLS.ID, Pass},
		"messaging TLS 1.1 fails":                {messaging, `,"tls":"1.1"`, messagingTLS.ID, Fail},
		"messaging TLS unknown value is unsure":  {messaging, `,"tls":"Custom"`, messagingTLS.ID, NotKnown},
		"messaging TLS omitted is unknown":       {messaging, ``, messagingTLS.ID, NotKnown},
		"messaging network Disabled passes":      {messaging, `,"network":"Disabled"`, messagingNetwork.ID, Pass},
		"messaging network Enabled fails":        {messaging, `,"network":"Enabled"`, messagingNetwork.ID, Fail},
		"messaging network unknown is unsure":    {messaging, `,"network":"Custom"`, messagingNetwork.ID, NotKnown},
		"messaging network omitted is unknown":   {messaging, ``, messagingNetwork.ID, NotKnown},
		"aks rbac enabled passes":                {aks, `,"rbac":true`, aksRBAC.ID, Pass},
		"aks rbac disabled fails":                {aks, `,"rbac":false`, aksRBAC.ID, Fail},
		"aks rbac omitted is unknown":            {aks, ``, aksRBAC.ID, NotKnown},
		"aks local accounts disabled passes":     {aks, `,"disableLocalAuth":true`, aksLocalAccounts.ID, Pass},
		"aks local accounts enabled fails":       {aks, `,"disableLocalAuth":false`, aksLocalAccounts.ID, Fail},
		"aks local accounts omitted is unknown":  {aks, ``, aksLocalAccounts.ID, NotKnown},
		"aks private cluster passes":             {aks, `,"privateCluster":true`, aksAPIAccess.ID, Pass},
		"aks restricted ranges pass":             {aks, `,"privateCluster":false,"authRanges":["203.0.113.0/24"]`, aksAPIAccess.ID, Pass},
		"aks single ip range passes":             {aks, `,"privateCluster":false,"authRanges":["203.0.113.10"]`, aksAPIAccess.ID, Pass},
		"aks open ranges fail":                   {aks, `,"privateCluster":false,"authRanges":["0.0.0.0/0"]`, aksAPIAccess.ID, Fail},
		"aks ipv6 open range fails":              {aks, `,"privateCluster":false,"authRanges":["::/0"]`, aksAPIAccess.ID, Fail},
		"aks broad v4 range fails":               {aks, `,"privateCluster":false,"authRanges":["0.0.0.0/1"]`, aksAPIAccess.ID, Fail},
		"aks blank range with public fails":      {aks, `,"privateCluster":false,"authRanges":[""]`, aksAPIAccess.ID, Fail},
		"aks blank range omitted private unsure": {aks, `,"authRanges":[""]`, aksAPIAccess.ID, NotKnown},
		"aks invalid range is unknown":           {aks, `,"privateCluster":false,"authRanges":["not-a-cidr"]`, aksAPIAccess.ID, NotKnown},
		"aks invalid plus open range fails":      {aks, `,"privateCluster":false,"authRanges":["not-a-cidr","0.0.0.0/0"]`, aksAPIAccess.ID, Fail},
		"aks public no ranges fails":             {aks, `,"privateCluster":false`, aksAPIAccess.ID, Fail},
		"aks api access omitted is unknown":      {aks, ``, aksAPIAccess.ID, NotKnown},
		"container app no ingress passes":        {containerApps, `,"hasIngress":false`, containerAppHTTPS.ID, Pass},
		"container app https enforced passes":    {containerApps, `,"hasIngress":true,"allowInsecure":false`, containerAppHTTPS.ID, Pass},
		"container app plain http fails":         {containerApps, `,"hasIngress":true,"allowInsecure":true`, containerAppHTTPS.ID, Fail},
		"container app allowInsecure null":       {containerApps, `,"hasIngress":true,"allowInsecure":null`, containerAppHTTPS.ID, NotKnown},
		"container app omitted is unknown":       {containerApps, ``, containerAppHTTPS.ID, NotKnown},
		"automation auth disabled passes":        {automation, `,"disableLocalAuth":true`, automationAuth.ID, Pass},
		"automation auth enabled fails":          {automation, `,"disableLocalAuth":false`, automationAuth.ID, Fail},
		"automation auth null is unknown":        {automation, `,"disableLocalAuth":null`, automationAuth.ID, NotKnown},
		"automation auth omitted is unknown":     {automation, ``, automationAuth.ID, NotKnown},
		"automation publicAccess false passes":   {automation, `,"publicAccess":false`, automationNetwork.ID, Pass},
		"automation publicAccess true fails":     {automation, `,"publicAccess":true`, automationNetwork.ID, Fail},
		"automation publicAccess null unsure":    {automation, `,"publicAccess":null`, automationNetwork.ID, NotKnown},
		"automation publicAccess omitted unsure": {automation, ``, automationNetwork.ID, NotKnown},
		"nic no public ip passes":                {nics, `,"ipConfigs":[{"properties":{"subnet":{"id":"/sub/s1"}}}]`, nicNoNSG.ID, Pass},
		"nic with own nsg passes":                {nics, `,"nsg":"/nsg/1","ipConfigs":[{"properties":{"publicIPAddress":{"id":"/pip/1"},"subnet":{"id":"/sub/s1"}}}]`, nicNoNSG.ID, Pass},
		"nic omitted ipConfigs is unknown":       {nics, ``, nicNoNSG.ID, NotKnown},
		"nic public missing subnet is unknown":   {nics, `,"ipConfigs":[{"properties":{"publicIPAddress":{"id":"/pip/1"},"subnet":{"id":"/subscriptions/other/subnet/s1"}}}]`, nicNoNSG.ID, NotKnown},
		"a vault without networks":               {vaults, `,"network":"","fallback":""`, vaultNetwork.ID, Fail},
		"a vault with networks":                  {vaults, `,"network":"Enabled","fallback":"Deny"`, vaultNetwork.ID, Pass},
		"SQL passwords":                          {sql, `,"entra":null`, sqlEntra.ID, Fail},
		"only Entra ID":                          {sql, `,"entra":true`, sqlEntra.ID, Pass},
		"SQL TLS 1.2 passes":                     {sql, `,"tls":"1.2"`, sqlTLS.ID, Pass},
		"SQL TLS 1.3 passes":                     {sql, `,"tls":"1.3"`, sqlTLS.ID, Pass},
		"SQL TLS 1.0 fails":                      {sql, `,"tls":"1.0"`, sqlTLS.ID, Fail},
		"SQL TLS 1.1 fails":                      {sql, `,"tls":"1.1"`, sqlTLS.ID, Fail},
		"SQL TLS None fails":                     {sql, `,"tls":"None"`, sqlTLS.ID, Fail},
		"SQL TLS empty is unknown":               {sql, `,"tls":""`, sqlTLS.ID, NotKnown},
		"SQL TLS unrecognised is unknown":        {sql, `,"tls":"Disabled"`, sqlTLS.ID, NotKnown},
		"SQL TLS omitted is unknown":             {sql, ``, sqlTLS.ID, NotKnown},
		"a SQL server for all":                   {sql, `,"network":"Enabled"`, sqlNetwork.ID, Fail},
		"a SQL server that does not say":         {sql, `,"network":""`, sqlNetwork.ID, NotKnown},
		"images for all":                         {registries, `,"anonymous":true`, registryAnonymous.ID, Fail},
		"it does not say who may pull":           {registries, ``, registryAnonymous.ID, NotKnown},
		"a shared administrator":                 {registries, `,"admin":true`, registryAdmin.ID, Fail},
		"registry network Disabled passes":       {registries, `,"network":"Disabled"`, registryNetwork.ID, Pass},
		"registry network Enabled fails":         {registries, `,"network":"Enabled"`, registryNetwork.ID, Fail},
		"registry network unknown is unsure":     {registries, `,"network":"Other"`, registryNetwork.ID, NotKnown},
		"registry network omitted is unknown":    {registries, ``, registryNetwork.ID, NotKnown},
		"a site without encryption":              {web, `,"https":false`, webHTTPS.ID, Fail},
		"web TLS 1.2 passes":                     {web, `,"tls":"1.2"`, webTLS.ID, Pass},
		"web TLS 1.3 passes":                     {web, `,"tls":"1.3"`, webTLS.ID, Pass},
		"web TLS 1.0 fails":                      {web, `,"tls":"1.0"`, webTLS.ID, Fail},
		"web TLS 1.1 fails":                      {web, `,"tls":"1.1"`, webTLS.ID, Fail},
		"web TLS empty is unknown":               {web, `,"tls":""`, webTLS.ID, NotKnown},
		"web TLS unrecognised is unknown":        {web, `,"tls":"None"`, webTLS.ID, NotKnown},
		"web TLS omitted is unknown":             {web, ``, webTLS.ID, NotKnown},
		"web FTPS Disabled passes":               {web, `,"ftps":"Disabled"`, webFTPS.ID, Pass},
		"web FTPS FtpsOnly passes":               {web, `,"ftps":"FtpsOnly"`, webFTPS.ID, Pass},
		"web FTPS AllAllowed fails":              {web, `,"ftps":"AllAllowed"`, webFTPS.ID, Fail},
		"web FTPS empty is unknown":              {web, `,"ftps":""`, webFTPS.ID, NotKnown},
		"web FTPS unrecognised is unknown":       {web, `,"ftps":"SftpOnly"`, webFTPS.ID, NotKnown},
		"web FTPS omitted is unknown":            {web, ``, webFTPS.ID, NotKnown},
		"web remote debug off passes":            {web, `,"remoteDebug":false`, webRemoteDebug.ID, Pass},
		"web remote debug on fails":              {web, `,"remoteDebug":true`, webRemoteDebug.ID, Fail},
		"web remote debug null is unknown":       {web, `,"remoteDebug":null`, webRemoteDebug.ID, NotKnown},
		"web remote debug omitted is unknown":    {web, ``, webRemoteDebug.ID, NotKnown},
	} {
		f := newFakeAzure(t)
		f.rows[c.kind] = "{" + at + c.row + "}"
		snap, err := f.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		got := result(t, snap, c.check)
		if got.Status != c.want || got.LookedAt != 1 || got.Status == Fail && (len(got.Wrong) != 1 || got.Wrong[0].Where != "Production, rg") {
			t.Errorf("%s: %+v", name, got)
		}
		switch c.check {
		case vaultSoftDelete.ID, cosmosKeys.ID, redisSSL.ID, aksRBAC.ID, aksLocalAccounts.ID, vmEncryptionAtHost.ID, storageCrossTenant.ID, messagingAuth.ID, webRemoteDebug.ID, automationAuth.ID, automationNetwork.ID:
			if got.Status == NotKnown && (len(got.Unsure) != 1 || got.Unsure[0].Note != "") {
				t.Errorf("%s: unsure resource should not carry a failure note: %+v", name, got.Unsure)
			}
			if got.Status == Fail && (len(got.Wrong) != 1 || got.Wrong[0].Note == "") {
				t.Errorf("%s: failing resource should carry a note: %+v", name, got.Wrong)
			}
		}
		if none := result(t, snap, map[bool]string{true: webHTTPS.ID, false: vaultPurge.ID}[c.kind == vaults]); none.Status != Nothing {
			t.Errorf("%s: there are none, and it says %+v", name, none)
		}
	}
}

func TestWhoOwnsASubscription(t *testing.T) {
	assign := func(role, scope, who, kind string) string {
		return fmt.Sprintf(`{"role":%q,"scope":%q,"who":%q,"kind":%q}`, role, scope, who, kind)
	}
	const group = "/providers/microsoft.management/managementgroups/root"
	for name, c := range map[string]struct {
		rows        []string
		owners, app string
	}{
		"three":                      {[]string{assign(ownerRole, "/subscriptions/s1", "1", "User"), assign(ownerRole, "/subscriptions/s1", "2", "User"), assign(ownerRole, "/subscriptions/s1", "3", "User")}, Pass, Pass},
		"a group of who knows whom":  {[]string{assign(ownerRole, "/subscriptions/s1", "1", "User"), assign(ownerRole, "/subscriptions/s1", "3", "Group")}, NotKnown, Pass},
		"nobody is listed":           {nil, NotKnown, NotKnown},
		"a group beside it":          {[]string{assign(ownerRole, "/subscriptions/s1", "1", "User"), assign(ownerRole, "/providers/microsoft.management/managementgroups/sandbox", "9", "ServicePrincipal")}, Pass, Pass},
		"one of them from above":     {[]string{assign(ownerRole, "/subscriptions/s1", "1", "User"), assign(ownerRole, "/subscriptions/s1", "2", "User"), assign(ownerRole, "/subscriptions/s1", "3", "User"), assign(ownerRole, group, "4", "User")}, Fail, Pass},
		"the same person twice":      {[]string{assign(ownerRole, "/subscriptions/s1", "1", "User"), assign(ownerRole, group, "1", "User"), assign(ownerRole, "/subscriptions/s1", "2", "User"), assign(ownerRole, "/", "3", "User")}, Pass, Pass},
		"only of a resource group":   {[]string{assign(ownerRole, "/subscriptions/s1", "1", "User"), assign(ownerRole, "/subscriptions/s1/resourcegroups/rg", "9", "ServicePrincipal")}, Pass, Pass},
		"an app":                     {[]string{assign(ownerRole, "/subscriptions/s1", "9", "ServicePrincipal"), assign(ownerRole, "/subscriptions/s1", "1", "User")}, Pass, Fail},
		"an app that lets others in": {[]string{assign(accessAdminRole, "/subscriptions/s1", "9", "ServicePrincipal"), assign(ownerRole, "/subscriptions/s1", "1", "User")}, Pass, Fail},
		"somebody else's":            {[]string{assign(ownerRole, "/subscriptions/s1", "1", "User"), assign(ownerRole, "/subscriptions/s2", "9", "ServicePrincipal")}, Pass, Pass},
	} {
		f := newFakeAzure(t)
		f.rows["microsoft.authorization/roleassignments"] = strings.Join(c.rows, ",")
		snap, err := f.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		if o, a := result(t, snap, fewOwners.ID), result(t, snap, ownerApps.ID); o.Status != c.owners || a.Status != c.app {
			t.Errorf("%s: owners %s (%+v), apps %s", name, o.Status, o.Wrong, a.Status)
		}
	}
}

// Nothing found has to mean that Numbat looked.
func TestWhatCannotBeReadIsNotGood(t *testing.T) {
	f := newFakeAzure(t)
	if _, err := f.read(t, "wrong"); err == nil || !strings.Contains(err.Error(), "did not accept the sign-in") {
		t.Errorf("%v", err)
	}
	f.fails["microsoft.storage/storageaccounts"] = http.StatusForbidden
	f.fails["microsoft.compute/virtualmachines"] = http.StatusForbidden
	f.fails["microsoft.dbforpostgresql/flexibleservers"] = http.StatusForbidden
	f.fails["microsoft.documentdb/databaseaccounts"] = http.StatusForbidden
	f.fails["microsoft.cache/redis"] = http.StatusForbidden
	f.fails["microsoft.servicebus/namespaces"] = http.StatusForbidden
	f.fails["microsoft.containerservice/managedclusters"] = http.StatusForbidden
	f.fails["microsoft.app/containerapps"] = http.StatusForbidden
	f.fails["microsoft.automation/automationaccounts"] = http.StatusForbidden
	f.rows["microsoft.web/sites"] = `{"name":"a","subscription":"s1","https":true}` + "\n" + `{"name":"b","subscription":"s1","https":false}`
	f.rows["microsoft.security/pricings"] = `{"name":"AppServices","subscription":"s1","tier":"Free"}`
	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, storagePublic.ID); got.Status != NotKnown || !strings.Contains(got.Found, "not allowed to read") || snap.Unread["storage accounts"] == "" {
		t.Errorf("%+v, %v", got, snap.Unread)
	}
	for _, id := range []string{vmEncryptionAtHost.ID, vmTrustedLaunch.ID, ossDBNetwork.ID, cosmosNetwork.ID, cosmosKeys.ID, redisSSL.ID, redisTLS.ID, redisNetwork.ID, messagingAuth.ID, messagingTLS.ID, messagingNetwork.ID, aksRBAC.ID, aksLocalAccounts.ID, aksAPIAccess.ID, containerAppHTTPS.ID, automationAuth.ID, automationNetwork.ID} {
		if got := result(t, snap, id); got.Status != NotKnown {
			t.Errorf("%s on forbidden query: %+v", id, got)
		}
	}
	delete(f.fails, "microsoft.compute/virtualmachines")
	delete(f.fails, "microsoft.dbforpostgresql/flexibleservers")
	delete(f.fails, "microsoft.documentdb/databaseaccounts")
	delete(f.fails, "microsoft.cache/redis")
	delete(f.fails, "microsoft.servicebus/namespaces")
	delete(f.fails, "microsoft.app/containerapps")
	delete(f.fails, "microsoft.automation/automationaccounts")
	delete(f.fails, "microsoft.containerservice/managedclusters")

	// Public NIC subnet NSG correlation (protected vs unprotected vs unreadable VNets).
	nicTest := newFakeAzure(t)
	nicTest.rows["microsoft.network/virtualnetworks"] = `{"name":"vnet","subscription":"s1","subnets":[{"id":"/sub/protected","properties":{"networkSecurityGroup":{"id":"/nsg/1"}}},{"id":"/sub/open","properties":{}}]}`
	nicTest.rows["microsoft.network/networkinterfaces"] = `{"name":"nic-ok","group":"rg","subscription":"s1","ipConfigs":[{"properties":{"publicIPAddress":{"id":"/pip/1"},"subnet":{"id":"/SUB/PROTECTED"}}}]}`
	if s, err := nicTest.read(t, "right"); err != nil || result(t, s, nicNoNSG.ID).Status != Pass {
		t.Errorf("protected subnet should pass: %v %+v", err, s)
	}
	nicTest.rows["microsoft.network/networkinterfaces"] = `{"name":"nic-bad","group":"rg","subscription":"s1","ipConfigs":[{"properties":{"publicIPAddress":{"id":"/pip/1"},"subnet":{"id":"/sub/open"}}}]}`
	if s, err := nicTest.read(t, "right"); err != nil || result(t, s, nicNoNSG.ID).Status != Fail {
		t.Errorf("unprotected subnet should fail: %v %+v", err, s)
	}
	nicTest.fails["microsoft.network/virtualnetworks"] = http.StatusForbidden
	if s, err := nicTest.read(t, "right"); err != nil || result(t, s, nicNoNSG.ID).Status != NotKnown {
		t.Errorf("forbidden vnets should be not_known: %v %+v", err, s)
	}
	if got := result(t, snap, webHTTPS.ID); got.LookedAt != 2 || got.WrongTotal != 1 {
		t.Errorf("the second page is missing: %+v", got)
	}
	if got := result(t, snap, defenderPlans.ID); got.Status != Fail || got.Wrong[0].Note != "It does not watch web apps" {
		t.Errorf("%+v", got)
	}
	f.rows["microsoft.security/pricings"] = `{"name":"AppServices","subscription":"s1","tier":"Standard"},{"name":"VirtualMachines","subscription":"s1","tier":"Free"}`
	defender := func() Finding {
		t.Helper()
		snap, err := f.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		return result(t, snap, defenderPlans.ID)
	}
	if got := defender(); got.Status != NotKnown {
		t.Errorf("nobody knows whether there is storage to watch: %+v", got)
	}
	f.rows["microsoft.compute/virtualmachines"] = `{"name":"vm","subscription":"s1"}`
	if got := defender(); got.Status != Fail || got.Wrong[0].Note != "It does not watch servers" {
		t.Errorf("%+v", got)
	}
	// A service that has stopped answering is not asked nine more times.
	delete(f.fails, "microsoft.storage/storageaccounts")
	f.asked, f.fails["microsoft.compute/virtualmachines"] = nil, http.StatusBadGateway
	if _, err := f.read(t, "right"); err != nil || !slices.ContainsFunc(f.asked, func(q string) bool { return strings.Contains(q, "microsoft.web/sites") }) {
		t.Errorf("one refusal stopped the rest: %v", err)
	}
	delete(f.fails, "microsoft.compute/virtualmachines")
	f.rows["microsoft.resources/subscriptions"] = ""
	if _, err := f.read(t, "right"); !errors.Is(err, errNoSubscriptions) {
		t.Errorf("an app that sees no subscription found nothing wrong: %v", err)
	}
	for _, q := range f.asked {
		if strings.ContainsAny(q, ";") || !strings.Contains(q, "| project ") && !strings.Contains(q, "| summarize ") {
			t.Errorf("it asks for more than it needs: %s", q)
		}
	}
}

func TestAFailedReadingKeepsTheLastOne(t *testing.T) {
	st, err := store.Open(":memory:")
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	f := newFakeAzure(t)
	now := time.Now()
	c := NewConnector(st, Config{Azure: AzureConfig{TenantID: "t", ClientID: "c", ClientSecret: "right", AuthorityURL: f.URL, ManagementURL: f.URL}, Atlassian: AtlassianConfig{Site: site(t, map[string]string{"/rest/api/3/serverInfo": "404"})}})
	c.now = func() time.Time { return now }
	azure := func() Service {
		t.Helper()
		s, err := c.Services(context.Background())
		if err != nil || len(s) != 3 || s[0].ID != Azure || s[1].Connected || !s[2].Connected {
			t.Fatalf("%v, %+v", err, s)
		}
		return s[0]
	}
	refresh := func() (questions int, err error) {
		f.asked = nil
		err = c.Refresh(t.Context(), now, time.Hour)
		return len(f.asked), err
	}
	if s := azure(); s.Snapshot != nil || !s.Connected {
		t.Errorf("%+v", s)
	}
	if n, err := refresh(); n == 0 || err == nil || !strings.Contains(err.Error(), "there is no Jira") {
		t.Errorf("%d questions, %v", n, err)
	}
	if s := azure(); s.Snapshot == nil || s.Problem != "" {
		t.Errorf("Azure works, and Jira does not: %+v", s)
	}
	// Jira still fails. That is no reason to read Azure again.
	now = now.Add(20 * time.Minute)
	if n, err := refresh(); n != 0 || err == nil {
		t.Errorf("%d questions, %v", n, err)
	}
	now = now.Add(5 * time.Minute)
	if _, err := refresh(); err != nil {
		t.Errorf("it was tried five minutes ago: %v", err)
	}
	now = now.Add(time.Hour)
	if n, _ := refresh(); n == 0 {
		t.Error("it is time to read Azure again")
	}

	f.fails["microsoft.security/assessments"] = http.StatusForbidden
	if err := c.Sync(t.Context()); !errors.Is(err, ErrPartly) || azure().Problem != "" {
		t.Errorf("%v, %+v", err, azure())
	}
	delete(f.fails, "microsoft.security/assessments")
	c.config.Azure.ClientSecret = "expired"
	if err := c.Sync(t.Context()); err == nil {
		t.Error("it said that it worked")
	}
	if s := azure(); s.Snapshot == nil || !strings.Contains(s.Problem, "sign-in") {
		t.Errorf("%+v", s)
	}
	c.config.Azure.TenantID = "another"
	if s := azure(); s.Snapshot != nil {
		t.Error("this is what another tenant looked like")
	}
	if err := NewConnector(st, Config{}).Sync(t.Context()); !errors.Is(err, ErrNotConnected) {
		t.Error(err)
	}
}

func TestTheSampleShowsEveryKindOfResult(t *testing.T) {
	seen := map[string]int{}
	for _, f := range slices.Concat(sampleAzure(time.Now()).Findings, sampleDevOps(time.Now()).Findings, sampleAtlassian(time.Now()).Findings) {
		seen[f.Status]++
		if f.Title == "" || f.Problem == "" || f.Why == "" || f.Fix == "" || !strings.HasPrefix(f.Learn, "https://learn.microsoft.com/") && !strings.HasPrefix(f.Learn, "https://support.atlassian.com/") || !slices.Contains([]string{"critical", "high", "medium", "low"}, f.Severity) {
			t.Errorf("%s says too little: %+v", f.ID, f.Check)
		}
	}
	if seen[Pass] == 0 || seen[Fail] == 0 || len(seen) < 2 {
		t.Errorf("%v", seen)
	}
}

func TestDefenderPlansCoverAKSAndDatabases(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.containerservice/managedclusters"] = `{"name":"aks1","subscription":"s1"}`
	f.rows["microsoft.dbforpostgresql/flexibleservers"] = `{"name":"pg1","subscription":"s1"}`
	f.rows["microsoft.documentdb/databaseaccounts"] = `{"name":"cosmos1","subscription":"s1"}`
	f.rows["microsoft.security/pricings"] = `{"name":"Containers","subscription":"s1","tier":"Free"},{"name":"OpenSourceRelationalDatabases","subscription":"s1","tier":"Free"},{"name":"CosmosDbs","subscription":"s1","tier":"Free"}`
	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	got := result(t, snap, defenderPlans.ID)
	if got.Status != Fail || !strings.Contains(got.Wrong[0].Note, "PostgreSQL and MySQL") || !strings.Contains(got.Wrong[0].Note, "Cosmos DB") || !strings.Contains(got.Wrong[0].Note, "containers") {
		t.Fatalf("unexpected defender plan finding: %+v", got)
	}

	// If AKS query fails, Containers plan is still reported as unknown (not silently skipped).
	f2 := newFakeAzure(t)
	f2.fails["microsoft.containerservice/managedclusters"] = http.StatusForbidden
	f2.rows["microsoft.security/pricings"] = `{"name":"Containers","subscription":"s1","tier":"Standard"}`
	snap2, err := f2.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got2 := result(t, snap2, defenderPlans.ID); got2.Status != NotKnown {
		t.Fatalf("expected NotKnown when AKS query is forbidden, got %+v", got2)
	}

	// If ACR exists and Containers plan is Free, a forbidden AKS query must not hide the Free plan.
	f3 := newFakeAzure(t)
	f3.fails["microsoft.containerservice/managedclusters"] = http.StatusForbidden
	f3.rows["microsoft.containerregistry/registries"] = `{"name":"acr1","subscription":"s1"}`
	f3.rows["microsoft.security/pricings"] = `{"name":"Containers","subscription":"s1","tier":"Free"}`
	snap3, err := f3.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got3 := result(t, snap3, defenderPlans.ID); got3.Status != Fail || !strings.Contains(got3.Wrong[0].Note, "containers") {
		t.Fatalf("expected Fail for Free Containers plan with ACR present, got %+v", got3)
	}

	// Unrecognised pricing tier must be reported as NotKnown, never silently passed.
	f4 := newFakeAzure(t)
	f4.rows["microsoft.storage/storageaccounts"] = `{"name":"st1","subscription":"s1"}`
	f4.rows["microsoft.security/pricings"] = `{"name":"StorageAccounts","subscription":"s1","tier":"Legacy"}`
	snap4, err := f4.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got4 := result(t, snap4, defenderPlans.ID); got4.Status != NotKnown || !strings.Contains(got4.Unsure[0].Note, "storage") {
		t.Fatalf("expected NotKnown for unrecognised tier Legacy, got %+v", got4)
	}
}

func TestAzureBackupAIAndAppGatewayChecks(t *testing.T) {
	t.Run("backup vaults soft delete and immutability fail closed", func(t *testing.T) {
		f := newFakeAzure(t)
		f.rows["microsoft.recoveryservices/vaults"] = strings.Join([]string{
			`{"name":"rsv-enabled","subscription":"s1","softDeleteState":"Enabled","immutabilityState":"Unlocked"}`,
			`{"name":"rsv-alwayson","subscription":"s1","softDeleteState":"AlwaysON","immutabilityState":"Locked"}`,
			`{"name":"rsv-bad","subscription":"s1","softDeleteState":"Disabled","immutabilityState":"Disabled"}`,
			`{"name":"rsv-unknown","subscription":"s1","softDeleteState":"Invalid","immutabilityState":""}`,
		}, ",")
		snap, err := f.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		sd := result(t, snap, backupSoftDelete.ID)
		if sd.Status != Fail || sd.WrongTotal != 1 || sd.Wrong[0].Name != "rsv-bad" || sd.UnsureTotal != 1 || sd.Unsure[0].Name != "rsv-unknown" {
			t.Fatalf("unexpected backupSoftDelete: %+v", sd)
		}
		imm := result(t, snap, backupImmutability.ID)
		if imm.Status != Fail || imm.WrongTotal != 1 || imm.Wrong[0].Name != "rsv-bad" || imm.UnsureTotal != 1 || imm.Unsure[0].Name != "rsv-unknown" {
			t.Fatalf("unexpected backupImmutability: %+v", imm)
		}

		fPass := newFakeAzure(t)
		fPass.rows["microsoft.recoveryservices/vaults"] = `{"name":"rsv-ok","subscription":"s1","softDeleteState":"AlwaysON","immutabilityState":"Locked"}`
		snapPass, err := fPass.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		if got := result(t, snapPass, backupSoftDelete.ID); got.Status != Pass {
			t.Errorf("backupSoftDelete pass case = %+v", got)
		}
		if got := result(t, snapPass, backupImmutability.ID); got.Status != Pass {
			t.Errorf("backupImmutability pass case = %+v", got)
		}
	})

	t.Run("AI services auth and network fail closed", func(t *testing.T) {
		f := newFakeAzure(t)
		f.rows["microsoft.cognitiveservices/accounts"] = strings.Join([]string{
			`{"name":"ai-private","subscription":"s1","disableLocalAuth":true,"network":"Disabled"}`,
			`{"name":"ai-deny","subscription":"s1","disableLocalAuth":true,"network":"Enabled","fallback":"Deny"}`,
			`{"name":"ai-open","subscription":"s1","disableLocalAuth":false,"network":"Enabled","fallback":"Allow"}`,
			`{"name":"ai-blank","subscription":"s1"}`,
		}, ",")
		snap, err := f.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		auth := result(t, snap, aiAuth.ID)
		if auth.Status != Fail || auth.WrongTotal != 1 || auth.Wrong[0].Name != "ai-open" || auth.UnsureTotal != 1 || auth.Unsure[0].Name != "ai-blank" {
			t.Fatalf("unexpected aiAuth: %+v", auth)
		}
		net := result(t, snap, aiNetwork.ID)
		if net.Status != Fail || net.WrongTotal != 1 || net.Wrong[0].Name != "ai-open" || net.UnsureTotal != 1 || net.Unsure[0].Name != "ai-blank" {
			t.Fatalf("unexpected aiNetwork: %+v", net)
		}
	})

	t.Run("application gateway WAF checks linked policy, embedded config and SKU", func(t *testing.T) {
		const (
			polPrev   = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/waf-prev"
			polDetect = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/waf-detect"
			polOff    = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/waf-off"
			polMiss   = "/subscriptions/s1/resourceGroups/rg/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/waf-missing"
		)
		f := newFakeAzure(t)
		f.rows["microsoft.network/applicationgatewaywebapplicationfirewallpolicies"] = strings.Join([]string{
			`{"id":"` + strings.ToLower(polPrev) + `","name":"waf-prev","wafState":"Enabled","wafMode":"Prevention"}`,
			`{"id":"` + polDetect + `","name":"waf-detect","wafState":"Enabled","wafMode":"Detection"}`,
			`{"id":"` + polOff + `","name":"waf-off","wafState":"Disabled","wafMode":"Prevention"}`,
		}, ",")
		f.rows["microsoft.network/applicationgateways"] = strings.Join([]string{
			`{"name":"agw-link-ok","subscription":"s1","wafPolicy":"` + polPrev + `"}`,
			`{"name":"agw-link-detect","subscription":"s1","wafPolicy":"` + polDetect + `"}`,
			`{"name":"agw-link-off","subscription":"s1","wafPolicy":"` + polOff + `"}`,
			`{"name":"agw-link-miss","subscription":"s1","wafPolicy":"` + polMiss + `"}`,
			`{"name":"agw-emb-ok","subscription":"s1","wafEnabled":true,"wafMode":"Prevention"}`,
			`{"name":"agw-emb-detect","subscription":"s1","wafEnabled":true,"wafMode":"Detection"}`,
			`{"name":"agw-emb-off","subscription":"s1","wafEnabled":false,"wafMode":"Prevention"}`,
			`{"name":"agw-std","subscription":"s1","skuTier":"Standard_v2"}`,
			`{"name":"agw-unknown","subscription":"s1","skuTier":"WAF_v2"}`,
		}, ",")
		snap, err := f.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		got := result(t, snap, appGatewayWAF.ID)
		if got.Status != Fail || got.WrongTotal != 5 || got.UnsureTotal != 2 {
			t.Fatalf("unexpected appGatewayWAF: %+v", got)
		}

		// When WAF policies query fails, linked gateways must report NotKnown (never Pass).
		fRefused := newFakeAzure(t)
		fRefused.fails["microsoft.network/applicationgatewaywebapplicationfirewallpolicies"] = http.StatusForbidden
		fRefused.rows["microsoft.network/applicationgateways"] = `{"name":"agw-link-ok","subscription":"s1","wafPolicy":"` + polPrev + `"}`
		snapRefused, err := fRefused.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		if refused := result(t, snapRefused, appGatewayWAF.ID); refused.Status != NotKnown {
			t.Fatalf("expected NotKnown when WAF policies query refused, got %+v", refused)
		}
	})

	t.Run("application gateway TLS checks minProtocolVersion and predefined policies", func(t *testing.T) {
		f := newFakeAzure(t)
		f.rows["microsoft.network/applicationgateways"] = strings.Join([]string{
			`{"name":"tls-12","subscription":"s1","sslMinProtocol":"TLSv1_2"}`,
			`{"name":"tls-13","subscription":"s1","sslMinProtocol":"TLSv1_3"}`,
			`{"name":"tls-10","subscription":"s1","sslMinProtocol":"TLSv1_0"}`,
			`{"name":"tls-11","subscription":"s1","sslMinProtocol":"TLSv1_1"}`,
			`{"name":"pol-2022s","subscription":"s1","sslPolicyName":"AppGwSslPolicy20220101S"}`,
			`{"name":"pol-2022","subscription":"s1","sslPolicyName":"AppGwSslPolicy20220101"}`,
			`{"name":"pol-2017s","subscription":"s1","sslPolicyName":"AppGwSslPolicy20170401S"}`,
			`{"name":"pol-2015","subscription":"s1","sslPolicyName":"AppGwSslPolicy20150501"}`,
			`{"name":"pol-2017","subscription":"s1","sslPolicyName":"AppGwSslPolicy20170401"}`,
			`{"name":"pol-custom-empty","subscription":"s1","sslPolicyType":"Custom"}`,
			`{"name":"pol-unknown","subscription":"s1","sslPolicyName":"AppGwSslPolicyFuture"}`,
		}, ",")
		snap, err := f.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		got := result(t, snap, appGatewayTLS.ID)
		if got.Status != Fail || got.WrongTotal != 4 || got.UnsureTotal != 2 {
			t.Fatalf("unexpected appGatewayTLS: %+v", got)
		}
	})
}

func TestAzureSearchAppConfigAndPGEntraChecks(t *testing.T) {
	t.Run("PostgreSQL flexible servers enforce Entra-only auth and ignore MySQL", func(t *testing.T) {
		f := newFakeAzure(t)
		f.rows["microsoft.dbforpostgresql/flexibleservers"] = strings.Join([]string{
			`{"name":"pg-entra-ok","subscription":"s1","resourceType":"microsoft.dbforpostgresql/flexibleservers","network":"Disabled","pgEntraAuth":"Enabled","pgPasswordAuth":"Disabled"}`,
			`{"name":"pg-pwd-on","subscription":"s1","resourceType":"microsoft.dbforpostgresql/flexibleservers","network":"Disabled","pgEntraAuth":"Enabled","pgPasswordAuth":"Enabled"}`,
			`{"name":"pg-entra-off","subscription":"s1","resourceType":"microsoft.dbforpostgresql/flexibleservers","network":"Disabled","pgEntraAuth":"Disabled","pgPasswordAuth":"Disabled"}`,
			`{"name":"pg-blank","subscription":"s1","resourceType":"microsoft.dbforpostgresql/flexibleservers","network":"Disabled"}`,
			`{"name":"pg-unknown","subscription":"s1","resourceType":"microsoft.dbforpostgresql/flexibleservers","network":"Disabled","pgEntraAuth":"Future","pgPasswordAuth":"Disabled"}`,
			`{"name":"mysql-ignored","subscription":"s1","resourceType":"microsoft.dbformysql/flexibleservers","network":"Disabled","pgPasswordAuth":"Enabled"}`,
		}, ",")
		snap, err := f.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		got := result(t, snap, pgEntraOnly.ID)
		if got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 2 {
			t.Fatalf("unexpected pgEntraOnly: %+v", got)
		}

		fMySQLOnly := newFakeAzure(t)
		fMySQLOnly.rows["microsoft.dbforpostgresql/flexibleservers"] = `{"name":"mysql-only","subscription":"s1","resourceType":"microsoft.dbformysql/flexibleservers","network":"Disabled"}`
		snapMySQL, err := fMySQLOnly.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		if got := result(t, snapMySQL, pgEntraOnly.ID); got.Status != Nothing {
			t.Fatalf("expected Nothing when only MySQL exists, got %+v", got)
		}
	})

	t.Run("AI Search and App Configuration auth and network fail closed", func(t *testing.T) {
		f := newFakeAzure(t)
		f.rows["microsoft.search/searchservices"] = strings.Join([]string{
			`{"name":"srch-ok","subscription":"s1","disableLocalAuth":true,"network":"Disabled"}`,
			`{"name":"srch-bad","subscription":"s1","disableLocalAuth":false,"network":"Enabled"}`,
			`{"name":"srch-blank","subscription":"s1","network":"Custom"}`,
		}, ",")
		f.rows["microsoft.appconfiguration/configurationstores"] = strings.Join([]string{
			`{"name":"cfg-ok","subscription":"s1","disableLocalAuth":true,"network":"Disabled"}`,
			`{"name":"cfg-bad","subscription":"s1","disableLocalAuth":false,"network":"Enabled"}`,
			`{"name":"cfg-blank","subscription":"s1"}`,
		}, ",")
		snap, err := f.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		for _, tc := range []struct {
			id, wrongName, unsureName string
		}{
			{searchAuth.ID, "srch-bad", "srch-blank"},
			{searchNetwork.ID, "srch-bad", "srch-blank"},
			{appConfigAuth.ID, "cfg-bad", "cfg-blank"},
			{appConfigNetwork.ID, "cfg-bad", "cfg-blank"},
		} {
			got := result(t, snap, tc.id)
			if got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != tc.wrongName || got.UnsureTotal != 1 || got.Unsure[0].Name != tc.unsureName {
				t.Errorf("%s: unexpected finding %+v", tc.id, got)
			}
		}
	})
}

func TestAzureEventGridDataFactoryAndMLChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.eventgrid/topics"] = strings.Join([]string{
		`{"name":"egt-ok","subscription":"s1","disableLocalAuth":true,"network":"Disabled"}`,
		`{"name":"egt-bad","subscription":"s1","disableLocalAuth":false,"network":"Enabled"}`,
		`{"name":"egt-blank","subscription":"s1","network":"Custom"}`,
	}, ",")
	f.rows["microsoft.datafactory/factories"] = strings.Join([]string{
		`{"name":"adf-ok","subscription":"s1","network":"Disabled"}`,
		`{"name":"adf-bad","subscription":"s1","network":"Enabled"}`,
		`{"name":"adf-blank","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.machinelearningservices/workspaces"] = strings.Join([]string{
		`{"name":"aml-ok","subscription":"s1","network":"Disabled"}`,
		`{"name":"aml-bad","subscription":"s1","network":"Enabled"}`,
		`{"name":"aml-blank","subscription":"s1","network":"Unknown"}`,
	}, ",")
	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, wrongName, unsureName string
	}{
		{eventGridAuth.ID, "egt-bad", "egt-blank"},
		{eventGridNetwork.ID, "egt-bad", "egt-blank"},
		{adfNetwork.ID, "adf-bad", "adf-blank"},
		{amlNetwork.ID, "aml-bad", "aml-blank"},
	} {
		got := result(t, snap, tc.id)
		if got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != tc.wrongName || got.UnsureTotal != 1 || got.Unsure[0].Name != tc.unsureName {
			t.Errorf("%s: unexpected finding %+v", tc.id, got)
		}
	}
}

func TestAzureSynapseSignalRAndBatchChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.synapse/workspaces"] = strings.Join([]string{
		`{"name":"syn-ok","subscription":"s1","network":"Disabled","entraOnly":true}`,
		`{"name":"syn-bad","subscription":"s1","network":"Enabled","entraOnly":false}`,
		`{"name":"syn-blank","subscription":"s1","network":"Custom"}`,
	}, ",")
	f.rows["microsoft.signalrservice/signalr"] = strings.Join([]string{
		`{"name":"sigr-ok","subscription":"s1","disableLocalAuth":true,"network":"Disabled"}`,
		`{"name":"sigr-bad","subscription":"s1","disableLocalAuth":false,"network":"Enabled"}`,
		`{"name":"sigr-blank","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.batch/batchaccounts"] = strings.Join([]string{
		`{"name":"batch-ok","subscription":"s1","network":"Disabled","authModes":["AAD","TaskAuthenticationToken"]}`,
		`{"name":"batch-bad","subscription":"s1","network":"Enabled","authModes":["AAD","sharedkey"]}`,
		`{"name":"batch-empty","subscription":"s1","network":"Custom","authModes":[]}`,
		`{"name":"batch-unknown","subscription":"s1","network":"Disabled","authModes":["AAD","FutureMode"]}`,
	}, ",")
	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, wrongName, unsureName string
		wantUnsure                int
	}{
		{synapseNetwork.ID, "syn-bad", "syn-blank", 1},
		{synapseEntra.ID, "syn-bad", "syn-blank", 1},
		{signalRAuth.ID, "sigr-bad", "sigr-blank", 1},
		{signalRNetwork.ID, "sigr-bad", "sigr-blank", 1},
		{batchAuth.ID, "batch-bad", "batch-empty", 2},
		{batchNetwork.ID, "batch-bad", "batch-empty", 1},
	} {
		got := result(t, snap, tc.id)
		if got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != tc.wrongName || got.UnsureTotal != tc.wantUnsure || got.Unsure[0].Name != tc.unsureName {
			t.Errorf("%s: unexpected finding %+v", tc.id, got)
		}
	}
}

func TestAzureLogAnalyticsAndIoTHubChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.operationalinsights/workspaces"] = strings.Join([]string{
		`{"name":"law-ok","subscription":"s1","retentionDays":90,"disableLocalAuth":true}`,
		`{"name":"law-bad","subscription":"s1","retentionDays":30,"disableLocalAuth":false}`,
		`{"name":"law-zero","subscription":"s1","retentionDays":0}`,
		`{"name":"law-blank","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.devices/iothubs"] = strings.Join([]string{
		`{"name":"iot-ok","subscription":"s1","disableLocalAuth":true,"tls":"1.2","network":"Disabled"}`,
		`{"name":"iot-bad","subscription":"s1","disableLocalAuth":false,"tls":"1.0","network":"Enabled"}`,
		`{"name":"iot-blank","subscription":"s1","tls":"Custom","network":"Unknown"}`,
	}, ",")
	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, wrongName, unsureName string
		wantUnsure                int
	}{
		{logsRetention.ID, "law-bad", "law-blank", 2},
		{logsAuth.ID, "law-bad", "law-blank", 2},
		{iotHubAuth.ID, "iot-bad", "iot-blank", 1},
		{iotHubTLS.ID, "iot-bad", "iot-blank", 1},
		{iotHubNetwork.ID, "iot-bad", "iot-blank", 1},
	} {
		got := result(t, snap, tc.id)
		if got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != tc.wrongName || got.UnsureTotal != tc.wantUnsure || got.Unsure[0].Name != tc.unsureName {
			t.Errorf("%s: unexpected finding %+v", tc.id, got)
		}
	}
}

func TestAzureDatabricksAndKustoChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.databricks/workspaces"] = strings.Join([]string{
		`{"name":"dbw-ok","subscription":"s1","noPublicIP":true,"network":"Disabled"}`,
		`{"name":"dbw-bad","subscription":"s1","noPublicIP":false,"network":"Enabled"}`,
		`{"name":"dbw-blank","subscription":"s1","network":"Custom"}`,
	}, ",")
	f.rows["microsoft.kusto/clusters"] = strings.Join([]string{
		`{"name":"kusto-ok","subscription":"s1","diskEncryption":true,"network":"Disabled"}`,
		`{"name":"kusto-bad","subscription":"s1","diskEncryption":false,"network":"Enabled"}`,
		`{"name":"kusto-blank","subscription":"s1"}`,
	}, ",")
	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, wrongName, unsureName string
	}{
		{databricksNPIP.ID, "dbw-bad", "dbw-blank"},
		{databricksNetwork.ID, "dbw-bad", "dbw-blank"},
		{kustoEncryption.ID, "kusto-bad", "kusto-blank"},
		{kustoNetwork.ID, "kusto-bad", "kusto-blank"},
	} {
		got := result(t, snap, tc.id)
		if got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != tc.wrongName || got.UnsureTotal != 1 || got.Unsure[0].Name != tc.unsureName {
			t.Errorf("%s: unexpected finding %+v", tc.id, got)
		}
	}
}

func TestAzureFrontDoorFirewallAndPurviewChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.network/frontdoorwebapplicationfirewallpolicies"] = strings.Join([]string{
		`{"name":"fdwaf-ok","subscription":"s1","wafState":"Enabled","wafMode":"Prevention"}`,
		`{"name":"fdwaf-detect","subscription":"s1","wafState":"Enabled","wafMode":"Detection"}`,
		`{"name":"fdwaf-off","subscription":"s1","wafState":"Disabled","wafMode":"Prevention"}`,
		`{"name":"fdwaf-blank","subscription":"s1"}`,
		`{"name":"fdwaf-partial","subscription":"s1","wafState":"Enabled"}`,
		`{"name":"fdwaf-unknown","subscription":"s1","wafState":"Enabled","wafMode":"Audit"}`,
	}, ",")
	f.rows["microsoft.network/azurefirewalls"] = strings.Join([]string{
		`{"name":"afw-ok","subscription":"s1","threatIntelMode":"Deny"}`,
		`{"name":"afw-alert","subscription":"s1","threatIntelMode":"Alert"}`,
		`{"name":"afw-off","subscription":"s1","threatIntelMode":"Off"}`,
		`{"name":"afw-blank","subscription":"s1"}`,
		`{"name":"afw-unknown","subscription":"s1","threatIntelMode":"Monitor"}`,
	}, ",")
	f.rows["microsoft.purview/accounts"] = strings.Join([]string{
		`{"name":"pview-ok","subscription":"s1","network":"Disabled","managedNetwork":"Disabled"}`,
		`{"name":"pview-both","subscription":"s1","network":"Enabled","managedNetwork":"Enabled"}`,
		`{"name":"pview-managed","subscription":"s1","network":"Disabled","managedNetwork":"Enabled"}`,
		`{"name":"pview-pub","subscription":"s1","network":"Enabled","managedNetwork":"Disabled"}`,
		`{"name":"pview-blank","subscription":"s1"}`,
		`{"name":"pview-partial","subscription":"s1","network":"Disabled"}`,
		`{"name":"pview-unknown","subscription":"s1","network":"Disabled","managedNetwork":"Custom"}`,
	}, ",")
	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, firstWrong, firstUnsure string
		wantWrong, wantUnsure       int
	}{
		{frontDoorWAF.ID, "fdwaf-detect", "fdwaf-blank", 2, 3},
		{firewallThreatIntel.ID, "afw-alert", "afw-blank", 2, 2},
		{purviewNetwork.ID, "pview-both", "pview-blank", 3, 3},
	} {
		got := result(t, snap, tc.id)
		if got.Status != Fail || got.WrongTotal != tc.wantWrong || got.Wrong[0].Name != tc.firstWrong || got.UnsureTotal != tc.wantUnsure || got.Unsure[0].Name != tc.firstUnsure {
			t.Errorf("%s: unexpected finding %+v", tc.id, got)
		}
	}
	if pv := result(t, snap, purviewNetwork.ID); !strings.Contains(pv.Wrong[0].Note, "Account and managed resources") || !strings.Contains(pv.Wrong[1].Note, "Managed resources") || !strings.Contains(pv.Wrong[2].Note, "Account allows") {
		t.Errorf("unexpected purview notes: %+v", pv.Wrong)
	}
}

func TestAzureBackupVaultAndAPIMChecks(t *testing.T) {
	f := newFakeAzure(t)
	allOff := `"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls11":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Ssl30":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls10":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls11":"false"`
	someOn := `"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10":"true","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls11":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Ssl30":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls10":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls11":"true"`
	partial := `"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls11":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Ssl30":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls10":"false"`
	unknown := `"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10":"maybe","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls11":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Ssl30":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls10":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls11":"false"`
	f.rows["microsoft.dataprotection/backupvaults"] = strings.Join([]string{
		`{"name":"bv-on","subscription":"s1","softDeleteState":"On","immutabilityState":"Unlocked"}`,
		`{"name":"bv-always","subscription":"s1","softDeleteState":"AlwaysOn","immutabilityState":"Locked"}`,
		`{"name":"bv-bad","subscription":"s1","softDeleteState":"Off","immutabilityState":"Disabled"}`,
		`{"name":"bv-blank","subscription":"s1"}`,
		`{"name":"bv-unknown","subscription":"s1","softDeleteState":"Maybe","immutabilityState":"Custom"}`,
	}, ",")
	f.rows["microsoft.apimanagement/service"] = strings.Join([]string{
		`{"name":"apim-ok","subscription":"s1","network":"Disabled","customProps":{` + allOff + `}}`,
		`{"name":"apim-bad","subscription":"s1","network":"Enabled","customProps":{` + someOn + `}}`,
		`{"name":"apim-blank","subscription":"s1"}`,
		`{"name":"apim-partial","subscription":"s1","network":"Disabled","customProps":{` + partial + `}}`,
		`{"name":"apim-unknown","subscription":"s1","network":"Custom","customProps":{` + unknown + `}}`,
	}, ",")
	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, firstWrong, firstUnsure string
		wantWrong, wantUnsure       int
	}{
		{backupVaultSoftDelete.ID, "bv-bad", "bv-blank", 1, 2},
		{backupVaultImmutability.ID, "bv-bad", "bv-blank", 1, 2},
		{apimNetwork.ID, "apim-bad", "apim-blank", 1, 2},
		{apimTLS.ID, "apim-bad", "apim-blank", 1, 3},
	} {
		got := result(t, snap, tc.id)
		if got.Status != Fail || got.WrongTotal != tc.wantWrong || got.Wrong[0].Name != tc.firstWrong || got.UnsureTotal != tc.wantUnsure || got.Unsure[0].Name != tc.firstUnsure {
			t.Errorf("%s: unexpected finding %+v", tc.id, got)
		}
	}
	if tls := result(t, snap, apimTLS.ID); !strings.Contains(tls.Wrong[0].Note, "Gateway TLS 1.0, Backend TLS 1.1") {
		t.Errorf("unexpected apimTLS note: %+v", tls.Wrong[0])
	}
}

func TestAzureSQLMIGrafanaAndWebPubSubChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.sql/managedinstances"] = strings.Join([]string{
		`{"name":"sqlmi-ok","subscription":"s1","publicDataEndpoint":false,"entra":true,"tls":"1.2"}`,
		`{"name":"sqlmi-bad","subscription":"s1","publicDataEndpoint":true,"entra":false,"tls":"1.0"}`,
		`{"name":"sqlmi-blank","subscription":"s1","tls":"Custom"}`,
	}, ",")
	f.rows["microsoft.dashboard/grafana"] = strings.Join([]string{
		`{"name":"amg-ok","subscription":"s1","network":"Disabled","apiKey":"Disabled"}`,
		`{"name":"amg-bad","subscription":"s1","network":"Enabled","apiKey":"Enabled"}`,
		`{"name":"amg-blank","subscription":"s1","network":"Custom","apiKey":"Unknown"}`,
	}, ",")
	f.rows["microsoft.signalrservice/webpubsub"] = strings.Join([]string{
		`{"name":"wps-ok","subscription":"s1","disableLocalAuth":true,"network":"Disabled"}`,
		`{"name":"wps-bad","subscription":"s1","disableLocalAuth":false,"network":"Enabled"}`,
		`{"name":"wps-blank","subscription":"s1"}`,
	}, ",")
	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, wrongName, unsureName string
	}{
		{sqlMINetwork.ID, "sqlmi-bad", "sqlmi-blank"},
		{sqlMIEntra.ID, "sqlmi-bad", "sqlmi-blank"},
		{sqlMITLS.ID, "sqlmi-bad", "sqlmi-blank"},
		{grafanaNetwork.ID, "amg-bad", "amg-blank"},
		{grafanaAPIKey.ID, "amg-bad", "amg-blank"},
		{webPubSubAuth.ID, "wps-bad", "wps-blank"},
		{webPubSubNetwork.ID, "wps-bad", "wps-blank"},
	} {
		got := result(t, snap, tc.id)
		if got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != tc.wrongName || got.UnsureTotal != 1 || got.Unsure[0].Name != tc.unsureName {
			t.Errorf("%s: unexpected finding %+v", tc.id, got)
		}
	}
}

func TestAzureDefenderARMVirtualDesktopAndRedisEnterpriseChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.resources/subscriptions"] = `{"subscription":"s1","name":"Prod"},{"subscription":"s2","name":"Dev"},{"subscription":"s3","name":"Sandbox"}`
	f.rows["microsoft.desktopvirtualization/hostpools"] = strings.Join([]string{
		`{"name":"hp-good","group":"rg1","subscription":"s1","network":"Disabled"}`,
		`{"name":"hp-all","group":"rg1","subscription":"s1","network":"Enabled"}`,
		`{"name":"hp-clients","group":"rg1","subscription":"s1","network":"EnabledForClientsOnly"}`,
		`{"name":"hp-hosts","group":"rg1","subscription":"s1","network":"EnabledForSessionHostsOnly"}`,
		`{"name":"hp-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.cache/redisenterprise"] = strings.Join([]string{
		`{"name":"re-good12","group":"rg1","subscription":"s1","tls":"1.2"}`,
		`{"name":"re-good13","group":"rg1","subscription":"s1","tls":"1.3"}`,
		`{"name":"re-bad10","group":"rg1","subscription":"s1","tls":"1.0"}`,
		`{"name":"re-bad11","group":"rg1","subscription":"s1","tls":"1.1"}`,
		`{"name":"re-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.security/pricings"] = strings.Join([]string{
		`{"subscription":"s1","name":"Arm","tier":"Standard"}`,
		`{"subscription":"s2","name":"Arm","tier":"Free"}`,
		`{"subscription":"s3","name":"Arm","tier":"Preview"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, avdNetwork.ID); got.Status != Fail || got.WrongTotal != 3 || got.UnsureTotal != 1 || got.Unsure[0].Name != "hp-blank" {
		t.Errorf("%s: unexpected finding %+v", avdNetwork.ID, got)
	}
	if got := result(t, snap, redisEntTLS.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 1 || got.Unsure[0].Name != "re-blank" {
		t.Errorf("%s: unexpected finding %+v", redisEntTLS.ID, got)
	}
	if got := result(t, snap, defenderARM.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "Dev" || got.UnsureTotal != 1 || got.Unsure[0].Name != "Sandbox" {
		t.Errorf("%s: unexpected finding %+v", defenderARM.ID, got)
	}

	// Missing Arm row must report not_known, not pass.
	f.rows["microsoft.security/pricings"] = `{"subscription":"s1","name":"StorageAccounts","tier":"Standard"}`
	snap, err = f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, defenderARM.ID); got.Status != NotKnown || got.UnsureTotal != 3 {
		t.Errorf("%s missing rows: got %+v, want not_known with 3 unsure", defenderARM.ID, got)
	}

	// Refused queries must report not_known.
	f.fails["microsoft.desktopvirtualization/hostpools"] = http.StatusForbidden
	f.fails["microsoft.cache/redisenterprise"] = http.StatusForbidden
	f.fails["microsoft.security/pricings"] = http.StatusForbidden
	snap, err = f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{avdNetwork.ID, redisEntTLS.ID, defenderARM.ID} {
		if got := result(t, snap, id); got.Status != NotKnown {
			t.Errorf("%s on 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureManagedHSMAVDWorkspaceAndWebScmTLSChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.keyvault/managedhsms"] = strings.Join([]string{
		`{"name":"mhsm-good","group":"rg1","subscription":"s1","purge":true,"network":"Disabled","fallback":"Deny"}`,
		`{"name":"mhsm-bad","group":"rg1","subscription":"s1","purge":false,"network":"Enabled","fallback":"Allow"}`,
		`{"name":"mhsm-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.desktopvirtualization/workspaces"] = strings.Join([]string{
		`{"name":"vdws-good","group":"rg1","subscription":"s1","network":"Disabled"}`,
		`{"name":"vdws-bad","group":"rg1","subscription":"s1","network":"Enabled"}`,
		`{"name":"vdws-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.web/sites"] = strings.Join([]string{
		`{"name":"app-good","group":"rg1","subscription":"s1","https":true,"tls":"1.2","scmTls":"1.2","ftps":"Disabled","remoteDebug":false}`,
		`{"name":"app-bad","group":"rg1","subscription":"s1","https":true,"tls":"1.2","scmTls":"1.0","ftps":"Disabled","remoteDebug":false}`,
		`{"name":"app-blank","group":"rg1","subscription":"s1","https":true,"tls":"1.2","ftps":"Disabled","remoteDebug":false}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, wrongName, unsureName string
	}{
		{mhsmPurge.ID, "mhsm-bad", "mhsm-blank"},
		{mhsmNetwork.ID, "mhsm-bad", "mhsm-blank"},
		{avdWorkspaceNetwork.ID, "vdws-bad", "vdws-blank"},
		{webScmTLS.ID, "app-bad", "app-blank"},
	} {
		got := result(t, snap, tc.id)
		if got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != tc.wrongName || got.UnsureTotal != 1 || got.Unsure[0].Name != tc.unsureName {
			t.Errorf("%s: unexpected finding %+v", tc.id, got)
		}
	}

	f.fails["microsoft.keyvault/managedhsms"] = http.StatusForbidden
	f.fails["microsoft.desktopvirtualization/workspaces"] = http.StatusForbidden
	f.fails["microsoft.web/sites"] = http.StatusForbidden
	snap, err = f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{mhsmPurge.ID, mhsmNetwork.ID, avdWorkspaceNetwork.ID, webScmTLS.ID} {
		if got := result(t, snap, id); got.Status != NotKnown {
			t.Errorf("%s on 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureAppInsightsRelayAndRedisEnterpriseNetworkChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.insights/components"] = strings.Join([]string{
		`{"name":"appi-good","group":"rg1","subscription":"s1","disableLocalAuth":true,"queryNetwork":"Disabled"}`,
		`{"name":"appi-bad","group":"rg1","subscription":"s1","disableLocalAuth":false,"queryNetwork":"Enabled"}`,
		`{"name":"appi-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.relay/namespaces"] = strings.Join([]string{
		`{"name":"relay-good","group":"rg1","subscription":"s1","network":"Disabled"}`,
		`{"name":"relay-nsp","group":"rg1","subscription":"s1","network":"SecuredByPerimeter"}`,
		`{"name":"relay-bad","group":"rg1","subscription":"s1","network":"Enabled"}`,
		`{"name":"relay-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.cache/redisenterprise"] = strings.Join([]string{
		`{"name":"re-good","group":"rg1","subscription":"s1","tls":"1.2","network":"Disabled"}`,
		`{"name":"re-bad","group":"rg1","subscription":"s1","tls":"1.2","network":"Enabled"}`,
		`{"name":"re-blank","group":"rg1","subscription":"s1","tls":"1.2"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, wrongName, unsureName string
	}{
		{appInsightsAuth.ID, "appi-bad", "appi-blank"},
		{appInsightsQueryNetwork.ID, "appi-bad", "appi-blank"},
		{relayNetwork.ID, "relay-bad", "relay-blank"},
		{redisEntNetwork.ID, "re-bad", "re-blank"},
	} {
		got := result(t, snap, tc.id)
		if got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != tc.wrongName || got.UnsureTotal != 1 || got.Unsure[0].Name != tc.unsureName {
			t.Errorf("%s: unexpected finding %+v", tc.id, got)
		}
	}

	f.fails["microsoft.insights/components"] = http.StatusForbidden
	f.fails["microsoft.relay/namespaces"] = http.StatusForbidden
	f.fails["microsoft.cache/redisenterprise"] = http.StatusForbidden
	snap, err = f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{appInsightsAuth.ID, appInsightsQueryNetwork.ID, relayNetwork.ID, redisEntNetwork.ID} {
		if got := result(t, snap, id); got.Status != NotKnown {
			t.Errorf("%s on 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureContainerAppEnvBotAndEventGridNamespaceChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.app/managedenvironments"] = strings.Join([]string{
		`{"name":"cae-good","group":"rg1","subscription":"s1","network":"Disabled"}`,
		`{"name":"cae-bad","group":"rg1","subscription":"s1","network":"Enabled"}`,
		`{"name":"cae-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.botservice/botservices"] = strings.Join([]string{
		`{"name":"bot-good","group":"rg1","subscription":"s1","disableLocalAuth":true,"network":"Disabled"}`,
		`{"name":"bot-nsp","group":"rg1","subscription":"s1","disableLocalAuth":true,"network":"SecuredByPerimeter"}`,
		`{"name":"bot-bad","group":"rg1","subscription":"s1","disableLocalAuth":false,"network":"Enabled"}`,
		`{"name":"bot-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.eventgrid/namespaces"] = strings.Join([]string{
		`{"name":"egns-good","group":"rg1","subscription":"s1","network":"Disabled"}`,
		`{"name":"egns-nsp","group":"rg1","subscription":"s1","network":"SecuredByPerimeter"}`,
		`{"name":"egns-bad","group":"rg1","subscription":"s1","network":"Enabled"}`,
		`{"name":"egns-blank","group":"rg1","subscription":"s1"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, wrongName, unsureName string
	}{
		{containerAppEnvNetwork.ID, "cae-bad", "cae-blank"},
		{botAuth.ID, "bot-bad", "bot-blank"},
		{botNetwork.ID, "bot-bad", "bot-blank"},
		{eventGridNSNetwork.ID, "egns-bad", "egns-blank"},
	} {
		got := result(t, snap, tc.id)
		if got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != tc.wrongName || got.UnsureTotal != 1 || got.Unsure[0].Name != tc.unsureName {
			t.Errorf("%s: unexpected finding %+v", tc.id, got)
		}
	}

	f.fails["microsoft.app/managedenvironments"] = http.StatusForbidden
	f.fails["microsoft.botservice/botservices"] = http.StatusForbidden
	f.fails["microsoft.eventgrid/namespaces"] = http.StatusForbidden
	snap, err = f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{containerAppEnvNetwork.ID, botAuth.ID, botNetwork.ID, eventGridNSNetwork.ID} {
		if got := result(t, snap, id); got.Status != NotKnown {
			t.Errorf("%s on 403: got %s, want not_known", id, got.Status)
		}
	}
	for _, area := range []string{"Container Apps environments", "Bot services", "Event Grid namespaces"} {
		if snap.Unread[area] == "" {
			t.Errorf("expected snap.Unread[%q] to be recorded on 403", area)
		}
	}
}

func TestAzureVMSSStorageOAuthAndStaticWebChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.compute/virtualmachinescalesets"] = strings.Join([]string{
		`{"name":"vmss-good","group":"rg1","subscription":"s1","hostEncryption":true,"securityType":"TrustedLaunch","secureBoot":true,"vTpm":true}`,
		`{"name":"vmss-bad","group":"rg1","subscription":"s1","hostEncryption":false,"securityType":"Standard","secureBoot":false,"vTpm":true}`,
		`{"name":"vmss-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.storage/storageaccounts"] = strings.Join([]string{
		`{"name":"st-good","group":"rg1","subscription":"s1","oauthDefault":true}`,
		`{"name":"st-bad","group":"rg1","subscription":"s1","oauthDefault":false}`,
		`{"name":"st-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.web/staticsites"] = strings.Join([]string{
		`{"name":"stapp-good","group":"rg1","subscription":"s1","network":"Disabled"}`,
		`{"name":"stapp-bad","group":"rg1","subscription":"s1","network":"Enabled"}`,
		`{"name":"stapp-blank","group":"rg1","subscription":"s1"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		id, wrongName, unsureName string
	}{
		{vmssEncryptionAtHost.ID, "vmss-bad", "vmss-blank"},
		{vmssTrustedLaunch.ID, "vmss-bad", "vmss-blank"},
		{storageOAuthDefault.ID, "st-bad", "st-blank"},
		{staticWebNetwork.ID, "stapp-bad", "stapp-blank"},
	} {
		got := result(t, snap, tc.id)
		if got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != tc.wrongName || got.UnsureTotal != 1 || got.Unsure[0].Name != tc.unsureName {
			t.Errorf("%s: unexpected finding %+v", tc.id, got)
		}
	}

	f.fails["microsoft.compute/virtualmachinescalesets"] = http.StatusForbidden
	f.fails["microsoft.storage/storageaccounts"] = http.StatusForbidden
	f.fails["microsoft.web/staticsites"] = http.StatusForbidden
	snap, err = f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{vmssEncryptionAtHost.ID, vmssTrustedLaunch.ID, storageOAuthDefault.ID, staticWebNetwork.ID} {
		if got := result(t, snap, id); got.Status != NotKnown {
			t.Errorf("%s on 403: got %s, want not_known", id, got.Status)
		}
	}
	for _, area := range []string{"virtual machine scale sets", "storage accounts", "Static Web Apps"} {
		if snap.Unread[area] == "" {
			t.Errorf("expected snap.Unread[%q] to be recorded on 403", area)
		}
	}
}

func TestAzureCosmosAndAKSHardeningChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.documentdb/databaseaccounts"] = strings.Join([]string{
		`{"name":"cosmos-good","group":"rg1","subscription":"s1","tls":"Tls12","disableMetaWrite":true}`,
		`{"name":"cosmos-good13","group":"rg1","subscription":"s1","tls":"Tls13","disableMetaWrite":true}`,
		`{"name":"cosmos-bad","group":"rg1","subscription":"s1","tls":"Tls11","disableMetaWrite":false}`,
		`{"name":"cosmos-bad10","group":"rg1","subscription":"s1","tls":"Tls","disableMetaWrite":true}`,
		`{"name":"cosmos-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.containerservice/managedclusters"] = strings.Join([]string{
		`{"name":"aks-azure","group":"rg1","subscription":"s1","netPolicy":"azure","azurePolicy":true}`,
		`{"name":"aks-calico","group":"rg1","subscription":"s1","netPolicy":"calico","azurePolicy":true}`,
		`{"name":"aks-cilium","group":"rg1","subscription":"s1","netPolicy":"cilium","azurePolicy":true}`,
		`{"name":"aks-bad","group":"rg1","subscription":"s1","netPolicy":"none","azurePolicy":false}`,
		`{"name":"aks-blank","group":"rg1","subscription":"s1"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, cosmosTLS.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 1 || got.Unsure[0].Name != "cosmos-blank" {
		t.Errorf("%s: unexpected finding %+v", cosmosTLS.ID, got)
	}
	if got := result(t, snap, cosmosMetadataWrite.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "cosmos-bad" || got.UnsureTotal != 1 || got.Unsure[0].Name != "cosmos-blank" {
		t.Errorf("%s: unexpected finding %+v", cosmosMetadataWrite.ID, got)
	}
	if got := result(t, snap, aksNetworkPolicy.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "aks-bad" || got.UnsureTotal != 1 || got.Unsure[0].Name != "aks-blank" {
		t.Errorf("%s: unexpected finding %+v", aksNetworkPolicy.ID, got)
	}
	if got := result(t, snap, aksAzurePolicy.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "aks-bad" || got.UnsureTotal != 1 || got.Unsure[0].Name != "aks-blank" {
		t.Errorf("%s: unexpected finding %+v", aksAzurePolicy.ID, got)
	}

	f.fails["microsoft.documentdb/databaseaccounts"] = http.StatusForbidden
	f.fails["microsoft.containerservice/managedclusters"] = http.StatusForbidden
	snap, err = f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{cosmosTLS.ID, cosmosMetadataWrite.ID, aksNetworkPolicy.ID, aksAzurePolicy.ID} {
		if got := result(t, snap, id); got.Status != NotKnown {
			t.Errorf("%s on 403: got %s, want not_known", id, got.Status)
		}
	}
	for _, area := range []string{"Cosmos DB accounts", "AKS clusters"} {
		if snap.Unread[area] == "" {
			t.Errorf("expected snap.Unread[%q] to be recorded on 403", area)
		}
	}
}

func TestAzureACSMapDefenderCSPMAndVMSSPlanChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.resources/subscriptions"] = `{"subscription":"s1","name":"Prod"},{"subscription":"s2","name":"Dev"},{"subscription":"s3","name":"Sandbox"}`
	f.rows["microsoft.communication/communicationservices"] = strings.Join([]string{
		`{"name":"acs-good","group":"rg1","subscription":"s1","disableLocalAuth":true}`,
		`{"name":"acs-bad","group":"rg1","subscription":"s1","disableLocalAuth":false}`,
		`{"name":"acs-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.maps/accounts"] = strings.Join([]string{
		`{"name":"maps-good","group":"rg1","subscription":"s1","disableLocalAuth":true}`,
		`{"name":"maps-bad","group":"rg1","subscription":"s1","disableLocalAuth":false}`,
		`{"name":"maps-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	// Subscription s1 has only a VMSS (no standalone VM), so Free VirtualMachines must fail AZ-DEFENDER-PLANS.
	f.rows["microsoft.compute/virtualmachinescalesets"] = `{"name":"vmss-only","group":"rg1","subscription":"s1","hostEncryption":true,"securityType":"TrustedLaunch","secureBoot":true,"vTpm":true}`
	f.rows["microsoft.security/pricings"] = strings.Join([]string{
		`{"subscription":"s1","name":"CloudPosture","tier":"Standard"}`,
		`{"subscription":"s1","name":"VirtualMachines","tier":"Free"}`,
		`{"subscription":"s2","name":"CloudPosture","tier":"Free"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, acsAuth.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "acs-bad" || got.UnsureTotal != 1 || got.Unsure[0].Name != "acs-blank" {
		t.Errorf("%s: unexpected finding %+v", acsAuth.ID, got)
	}
	if got := result(t, snap, mapsAuth.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "maps-bad" || got.UnsureTotal != 1 || got.Unsure[0].Name != "maps-blank" {
		t.Errorf("%s: unexpected finding %+v", mapsAuth.ID, got)
	}
	if got := result(t, snap, defenderCSPM.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "Dev" || got.UnsureTotal != 1 || got.Unsure[0].Name != "Sandbox" {
		t.Errorf("%s: unexpected finding %+v", defenderCSPM.ID, got)
	}
	if got := result(t, snap, defenderPlans.ID); got.Status != Fail || got.WrongTotal != 1 || !strings.Contains(got.Wrong[0].Note, "servers") {
		t.Errorf("%s with VMSS only: unexpected finding %+v", defenderPlans.ID, got)
	}

	f.fails["microsoft.communication/communicationservices"] = http.StatusForbidden
	f.fails["microsoft.maps/accounts"] = http.StatusForbidden
	f.fails["microsoft.security/pricings"] = http.StatusForbidden
	snap, err = f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{acsAuth.ID, mapsAuth.ID, defenderCSPM.ID} {
		if got := result(t, snap, id); got.Status != NotKnown {
			t.Errorf("%s on 403: got %s, want not_known", id, got.Status)
		}
	}
	for _, area := range []string{"Communication Services", "Azure Maps accounts", "Defender plans"} {
		if snap.Unread[area] == "" {
			t.Errorf("expected snap.Unread[%q] to be recorded on 403", area)
		}
	}
}

func TestDefenderPlanCoversAPIManagement(t *testing.T) {
	// Free Api tier fails when API Management exists in the subscription.
	f := newFakeAzure(t)
	f.rows["microsoft.apimanagement/service"] = `{"name":"apim-1","group":"rg1","subscription":"s1","network":"Disabled"}`
	f.rows["microsoft.security/pricings"] = `{"subscription":"s1","name":"Api","tier":"Free"}`
	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, defenderPlans.ID); got.Status != Fail || !strings.Contains(got.Wrong[0].Note, "API Management") {
		t.Fatalf("expected Api Free to fail AZ-DEFENDER-PLANS, got %+v", got)
	}

	// Standard Api tier passes.
	f.rows["microsoft.security/pricings"] = `{"subscription":"s1","name":"Api","tier":"Standard"}`
	snap, err = f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, defenderPlans.ID); got.Status != Pass {
		t.Fatalf("expected Api Standard to pass AZ-DEFENDER-PLANS, got %+v", got)
	}

	// Missing Api pricing fails closed as NotKnown.
	f.rows["microsoft.security/pricings"] = ""
	snap, err = f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, defenderPlans.ID); got.Status != NotKnown || !strings.Contains(got.Unsure[0].Note, "API Management") {
		t.Fatalf("expected missing Api pricing to report not_known, got %+v", got)
	}

	// 403 reading API Management services reports NotKnown.
	f2 := newFakeAzure(t)
	f2.fails["microsoft.apimanagement/service"] = http.StatusForbidden
	f2.rows["microsoft.security/pricings"] = `{"subscription":"s1","name":"Api","tier":"Standard"}`
	snap2, err := f2.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap2, defenderPlans.ID); got.Status != NotKnown || !strings.Contains(got.Unsure[0].Note, "API Management") {
		t.Fatalf("expected 403 on APIM to report not_known, got %+v", got)
	}

	// No API Management service in the subscription means Api plan is not required.
	f3 := newFakeAzure(t)
	f3.rows["microsoft.security/pricings"] = `{"subscription":"s1","name":"Api","tier":"Free"}`
	snap3, err := f3.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap3, defenderPlans.ID); got.Status != Pass {
		t.Fatalf("expected Api Free without APIM to pass AZ-DEFENDER-PLANS, got %+v", got)
	}
}

func TestAzureStorageSFTPDBBackupAndRegistryExportChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.storage/storageaccounts"] = strings.Join([]string{
		`{"name":"st-no-hns","group":"rg1","subscription":"s1","hnsEnabled":false}`,
		`{"name":"st-off","group":"rg1","subscription":"s1","hnsEnabled":true,"sftpEnabled":false,"localUserEnabled":false}`,
		`{"name":"st-sftp","group":"rg1","subscription":"s1","hnsEnabled":true,"sftpEnabled":true,"localUserEnabled":false}`,
		`{"name":"st-local","group":"rg1","subscription":"s1","hnsEnabled":true,"sftpEnabled":false,"localUserEnabled":true}`,
		`{"name":"st-hns-blank","group":"rg1","subscription":"s1","hnsEnabled":true}`,
		`{"name":"st-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.dbforpostgresql/flexibleservers"] = strings.Join([]string{
		`{"name":"pg-good","group":"rg1","subscription":"s1","resourceType":"microsoft.dbforpostgresql/flexibleservers","backupRetentionDays":14}`,
		`{"name":"pg-short","group":"rg1","subscription":"s1","resourceType":"microsoft.dbforpostgresql/flexibleservers","backupRetentionDays":7}`,
		`{"name":"pg-missing","group":"rg1","subscription":"s1","resourceType":"microsoft.dbforpostgresql/flexibleservers"}`,
	}, ",")
	f.rows["microsoft.containerregistry/registries"] = strings.Join([]string{
		`{"name":"acr-disabled","group":"rg1","subscription":"s1","exportPolicy":"disabled"}`,
		`{"name":"acr-enabled","group":"rg1","subscription":"s1","exportPolicy":"enabled"}`,
		`{"name":"acr-blank","group":"rg1","subscription":"s1"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, storageSFTP.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 2 {
		t.Errorf("%s: unexpected finding %+v", storageSFTP.ID, got)
	}
	if got := result(t, snap, pgMySQLBackup.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "pg-short" || got.UnsureTotal != 1 || got.Unsure[0].Name != "pg-missing" {
		t.Errorf("%s: unexpected finding %+v", pgMySQLBackup.ID, got)
	}
	if got := result(t, snap, registryExport.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "acr-enabled" || got.UnsureTotal != 1 || got.Unsure[0].Name != "acr-blank" {
		t.Errorf("%s: unexpected finding %+v", registryExport.ID, got)
	}

	f.fails["microsoft.storage/storageaccounts"] = http.StatusForbidden
	f.fails["microsoft.dbforpostgresql/flexibleservers"] = http.StatusForbidden
	f.fails["microsoft.containerregistry/registries"] = http.StatusForbidden
	snap, err = f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{storageSFTP.ID, pgMySQLBackup.ID, registryExport.ID} {
		if got := result(t, snap, id); got.Status != NotKnown {
			t.Errorf("%s on 403: got %s, want not_known", id, got.Status)
		}
	}
	for _, area := range []string{"storage accounts", "PostgreSQL and MySQL servers", "container registries"} {
		if snap.Unread[area] == "" {
			t.Errorf("expected snap.Unread[%q] on 403", area)
		}
	}
}

func TestAzureSQLFirewallAndLinuxSSHPasswordChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.sql/servers"] = strings.Join([]string{
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-open","name":"sql-open","group":"rg1","subscription":"s1","network":"Enabled"}`,
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-closed","name":"sql-closed","group":"rg1","subscription":"s1","network":"Disabled"}`,
	}, ",")
	f.rows["microsoft.sql/servers/firewallrules"] = strings.Join([]string{
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-open/firewallRules/office","name":"office","group":"rg1","subscription":"s1","startIp":"203.0.113.10","endIp":"203.0.113.10"}`,
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-open/firewallRules/allow-azure","name":"allow-azure","group":"rg1","subscription":"s1","startIp":"0.0.0.0","endIp":"0.0.0.0"}`,
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-open/firewallRules/allow-all","name":"allow-all","group":"rg1","subscription":"s1","startIp":"0.0.0.0","endIp":"255.255.255.255"}`,
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-open/firewallRules/bad-ip","name":"bad-ip","group":"rg1","subscription":"s1","startIp":"","endIp":""}`,
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-closed/firewallRules/ignored","name":"ignored","group":"rg1","subscription":"s1","startIp":"0.0.0.0","endIp":"255.255.255.255"}`,
	}, ",")
	f.rows["microsoft.compute/virtualmachines"] = strings.Join([]string{
		`{"name":"vm-lin-ok","group":"rg1","subscription":"s1","osType":"Linux","disablePasswordAuth":true}`,
		`{"name":"vm-lin-bad","group":"rg1","subscription":"s1","osType":"Linux","disablePasswordAuth":false}`,
		`{"name":"vm-lin-blank","group":"rg1","subscription":"s1","osType":"Linux"}`,
		`{"name":"vm-win","group":"rg1","subscription":"s1","osType":"Windows"}`,
	}, ",")
	f.rows["microsoft.compute/virtualmachinescalesets"] = strings.Join([]string{
		`{"name":"vmss-lin-ok","group":"rg1","subscription":"s1","osType":"Linux","disablePasswordAuth":true}`,
		`{"name":"vmss-lin-bad","group":"rg1","subscription":"s1","osType":"Linux","disablePasswordAuth":false}`,
		`{"name":"vmss-lin-blank","group":"rg1","subscription":"s1","osType":"Linux"}`,
		`{"name":"vmss-win","group":"rg1","subscription":"s1","osType":"Windows"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, sqlFirewall.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 1 || !strings.Contains(got.Wrong[0].Note, "0.0.0.0") {
		t.Errorf("%s: unexpected finding %+v", sqlFirewall.ID, got)
	}
	if got := result(t, snap, vmSSHPassword.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "vm-lin-bad" || got.UnsureTotal != 1 || got.Unsure[0].Name != "vm-lin-blank" {
		t.Errorf("%s: unexpected finding %+v", vmSSHPassword.ID, got)
	}
	if got := result(t, snap, vmssSSHPassword.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "vmss-lin-bad" || got.UnsureTotal != 1 || got.Unsure[0].Name != "vmss-lin-blank" {
		t.Errorf("%s: unexpected finding %+v", vmssSSHPassword.ID, got)
	}

	// If SQL servers query fails, firewall rules on disabled servers are not skipped.
	f.fails["microsoft.sql/servers"] = http.StatusForbidden
	snap, err = f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, sqlFirewall.ID); got.Status != Fail || got.WrongTotal != 3 {
		t.Errorf("%s with SQL servers 403: expected 3 failing rules, got %+v", sqlFirewall.ID, got)
	}

	// 403 on each query reports NotKnown and populates snap.Unread.
	f2 := newFakeAzure(t)
	f2.fails["microsoft.sql/servers/firewallrules"] = http.StatusForbidden
	f2.fails["microsoft.compute/virtualmachines"] = http.StatusForbidden
	f2.fails["microsoft.compute/virtualmachinescalesets"] = http.StatusForbidden
	snap2, err := f2.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{sqlFirewall.ID, vmSSHPassword.ID, vmssSSHPassword.ID} {
		if got := result(t, snap2, id); got.Status != NotKnown {
			t.Errorf("%s on 403: got %s, want not_known", id, got.Status)
		}
	}
	for _, area := range []string{"SQL firewall rules", "virtual machines", "virtual machine scale sets"} {
		if snap2.Unread[area] == "" {
			t.Errorf("expected snap.Unread[%q] on 403", area)
		}
	}
}

func TestAzureDiskEntraAuthAndAKSRBACUpgradeChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.compute/disks"] = strings.Join([]string{
		`{"name":"disk-ok","group":"rg1","subscription":"s1","dataAccessAuthMode":"AzureActiveDirectory"}`,
		`{"name":"disk-bad","group":"rg1","subscription":"s1","dataAccessAuthMode":"None"}`,
		`{"name":"disk-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.containerservice/managedclusters"] = strings.Join([]string{
		`{"name":"aks-patch","group":"rg1","subscription":"s1","aadManaged":true,"azureRBAC":true,"upgradeChannel":"patch"}`,
		`{"name":"aks-stable","group":"rg1","subscription":"s1","aadManaged":true,"azureRBAC":true,"upgradeChannel":"stable"}`,
		`{"name":"aks-rapid","group":"rg1","subscription":"s1","aadManaged":true,"azureRBAC":true,"upgradeChannel":"rapid"}`,
		`{"name":"aks-node","group":"rg1","subscription":"s1","aadManaged":true,"azureRBAC":true,"upgradeChannel":"node-image"}`,
		`{"name":"aks-no-aad","group":"rg1","subscription":"s1","aadManaged":false,"azureRBAC":true,"upgradeChannel":"none"}`,
		`{"name":"aks-no-rbac","group":"rg1","subscription":"s1","aadManaged":true,"azureRBAC":false,"upgradeChannel":"none"}`,
		`{"name":"aks-partial","group":"rg1","subscription":"s1","aadManaged":true}`,
		`{"name":"aks-blank","group":"rg1","subscription":"s1"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, diskEntraAuth.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "disk-bad" || got.UnsureTotal != 1 || got.Unsure[0].Name != "disk-blank" {
		t.Errorf("%s: unexpected finding %+v", diskEntraAuth.ID, got)
	}
	if got := result(t, snap, aksAzureRBAC.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 2 {
		t.Errorf("%s: unexpected finding %+v", aksAzureRBAC.ID, got)
	}
	if got := result(t, snap, aksAutoUpgrade.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 2 {
		t.Errorf("%s: unexpected finding %+v", aksAutoUpgrade.ID, got)
	}

	// All four passing upgrade channels and both Entra RBAC flags pass cleanly.
	fPass := newFakeAzure(t)
	fPass.rows["microsoft.compute/disks"] = `{"name":"disk-ok","group":"rg1","subscription":"s1","dataAccessAuthMode":"AzureActiveDirectory"}`
	fPass.rows["microsoft.containerservice/managedclusters"] = strings.Join([]string{
		`{"name":"aks-patch","group":"rg1","subscription":"s1","aadManaged":true,"azureRBAC":true,"upgradeChannel":"patch"}`,
		`{"name":"aks-stable","group":"rg1","subscription":"s1","aadManaged":true,"azureRBAC":true,"upgradeChannel":"stable"}`,
		`{"name":"aks-rapid","group":"rg1","subscription":"s1","aadManaged":true,"azureRBAC":true,"upgradeChannel":"rapid"}`,
		`{"name":"aks-node","group":"rg1","subscription":"s1","aadManaged":true,"azureRBAC":true,"upgradeChannel":"node-image"}`,
	}, ",")
	snapPass, err := fPass.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{diskEntraAuth.ID, aksAzureRBAC.ID, aksAutoUpgrade.ID} {
		if got := result(t, snapPass, id); got.Status != Pass {
			t.Errorf("%s: expected pass, got %+v", id, got)
		}
	}

	// 403 on disks and AKS reports NotKnown and populates snap.Unread.
	fFail := newFakeAzure(t)
	fFail.fails["microsoft.compute/disks"] = http.StatusForbidden
	fFail.fails["microsoft.containerservice/managedclusters"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{diskEntraAuth.ID, aksAzureRBAC.ID, aksAutoUpgrade.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s on 403: got %s, want not_known", id, got.Status)
		}
	}
	for _, area := range []string{"managed disks", "AKS clusters"} {
		if snapFail.Unread[area] == "" {
			t.Errorf("expected snap.Unread[%q] on 403", area)
		}
	}
}

func TestAzureLogicAppTriggersAndAKSWorkloadDefenderChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.logic/workflows"] = strings.Join([]string{
		`{"name":"la-disabled","group":"rg1","subscription":"s1","workflowState":"Disabled","workflowTriggers":{"manual":{"type":"Request","kind":"Http"}}}`,
		`{"name":"la-timer","group":"rg1","subscription":"s1","workflowState":"Enabled","workflowTriggers":{"tick":{"type":"Recurrence"}}}`,
		`{"name":"la-only-apps","group":"rg1","subscription":"s1","workflowState":"Enabled","workflowTriggers":{"manual":{"type":"Request","kind":"Http"}},"triggerAccess":{"allowedCallerIpAddresses":[]}}`,
		`{"name":"la-narrow","group":"rg1","subscription":"s1","workflowState":"Enabled","workflowTriggers":{"manual":{"type":"Request","kind":"Http"}},"triggerAccess":{"allowedCallerIpAddresses":[{"addressRange":"203.0.113.0/24"},{"addressRange":"192.0.2.1-192.0.2.20"}]}}`,
		`{"name":"la-open-missing","group":"rg1","subscription":"s1","workflowState":"Enabled","workflowTriggers":{"manual":{"type":"Request","kind":"Http"}}}`,
		`{"name":"la-open-cidr","group":"rg1","subscription":"s1","workflowState":"Enabled","workflowTriggers":{"manual":{"type":"Request","kind":"Http"}},"triggerAccess":{"allowedCallerIpAddresses":[{"addressRange":"0.0.0.0/0"}]}}`,
		`{"name":"la-open-range","group":"rg1","subscription":"s1","workflowState":"Enabled","workflowTriggers":{"manual":{"type":"Request","kind":"Http"}},"triggerAccess":{"allowedCallerIpAddresses":[{"addressRange":"0.0.0.0-255.255.255.255"}]}}`,
		`{"name":"la-bad-range","group":"rg1","subscription":"s1","workflowState":"Enabled","workflowTriggers":{"manual":{"type":"Request","kind":"Http"}},"triggerAccess":{"allowedCallerIpAddresses":[{"addressRange":"not-an-ip"}]}}`,
		`{"name":"la-blank","group":"rg1","subscription":"s1","workflowState":"Enabled"}`,
	}, ",")
	f.rows["microsoft.containerservice/managedclusters"] = strings.Join([]string{
		`{"name":"aks-ok","group":"rg1","subscription":"s1","oidcEnabled":true,"workloadIdentity":true,"defenderSensor":true}`,
		`{"name":"aks-no-oidc","group":"rg1","subscription":"s1","oidcEnabled":false,"workloadIdentity":true,"defenderSensor":true}`,
		`{"name":"aks-no-wi","group":"rg1","subscription":"s1","oidcEnabled":true,"workloadIdentity":false,"defenderSensor":false}`,
		`{"name":"aks-partial","group":"rg1","subscription":"s1","oidcEnabled":true}`,
		`{"name":"aks-blank","group":"rg1","subscription":"s1"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, logicAppTriggers.ID); got.Status != Fail || got.WrongTotal != 3 || got.UnsureTotal != 2 {
		t.Errorf("%s: unexpected finding %+v", logicAppTriggers.ID, got)
	}
	if got := result(t, snap, aksWorkloadIdentity.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 2 {
		t.Errorf("%s: unexpected finding %+v", aksWorkloadIdentity.ID, got)
	}
	if got := result(t, snap, aksDefenderSensor.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "aks-no-wi" || got.UnsureTotal != 2 {
		t.Errorf("%s: unexpected finding %+v", aksDefenderSensor.ID, got)
	}

	// All passing configurations pass cleanly.
	fPass := newFakeAzure(t)
	fPass.rows["microsoft.logic/workflows"] = strings.Join([]string{
		`{"name":"la-only-apps","group":"rg1","subscription":"s1","workflowState":"Enabled","workflowTriggers":{"manual":{"type":"Request","kind":"Http"}},"triggerAccess":{"allowedCallerIpAddresses":[]}}`,
		`{"name":"la-narrow","group":"rg1","subscription":"s1","workflowState":"Enabled","workflowTriggers":{"manual":{"type":"Request","kind":"Http"}},"triggerAccess":{"allowedCallerIpAddresses":[{"addressRange":"203.0.113.0/24"},{"addressRange":"192.0.2.1-192.0.2.20"}]}}`,
	}, ",")
	fPass.rows["microsoft.containerservice/managedclusters"] = `{"name":"aks-ok","group":"rg1","subscription":"s1","oidcEnabled":true,"workloadIdentity":true,"defenderSensor":true}`
	snapPass, err := fPass.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{logicAppTriggers.ID, aksWorkloadIdentity.ID, aksDefenderSensor.ID} {
		if got := result(t, snapPass, id); got.Status != Pass {
			t.Errorf("%s: expected pass, got %+v", id, got)
		}
	}

	// 403 on Logic Apps and AKS reports NotKnown and populates snap.Unread.
	fFail := newFakeAzure(t)
	fFail.fails["microsoft.logic/workflows"] = http.StatusForbidden
	fFail.fails["microsoft.containerservice/managedclusters"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{logicAppTriggers.ID, aksWorkloadIdentity.ID, aksDefenderSensor.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s on 403: got %s, want not_known", id, got.Status)
		}
	}
	for _, area := range []string{"Logic Apps", "AKS clusters"} {
		if snapFail.Unread[area] == "" {
			t.Errorf("expected snap.Unread[%q] on 403", area)
		}
	}
}

func TestAzureRedisAuthAndStorageSASPolicyChecks(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.cache/redis"] = strings.Join([]string{
		`{"name":"redis-good","group":"rg1","subscription":"s1","nonSSL":false,"tls":"1.2","network":"Disabled","disableLocalAuth":true}`,
		`{"name":"redis-bad","group":"rg1","subscription":"s1","nonSSL":false,"tls":"1.2","network":"Disabled","disableLocalAuth":false}`,
		`{"name":"redis-blank","group":"rg1","subscription":"s1","nonSSL":false,"tls":"1.2","network":"Disabled"}`,
	}, ",")
	f.rows["microsoft.storage/storageaccounts"] = strings.Join([]string{
		`{"name":"st-nokeys","group":"rg1","subscription":"s1","keys":false}`,
		`{"name":"st-log-1d","group":"rg1","subscription":"s1","keys":true,"sasPeriod":"1.00:00:00","sasAction":"Log"}`,
		`{"name":"st-block-7d","group":"rg1","subscription":"s1","keys":true,"sasPeriod":"7.00:00:00","sasAction":"Block"}`,
		`{"name":"st-over-1s","group":"rg1","subscription":"s1","keys":true,"sasPeriod":"7.00:00:01","sasAction":"Log"}`,
		`{"name":"st-30d","group":"rg1","subscription":"s1","keys":true,"sasPeriod":"30.00:00:00","sasAction":"Log"}`,
		`{"name":"st-missing","group":"rg1","subscription":"s1","keys":true}`,
		`{"name":"st-malformed","group":"rg1","subscription":"s1","keys":true,"sasPeriod":"7d","sasAction":"Log"}`,
		`{"name":"st-badaction","group":"rg1","subscription":"s1","keys":true,"sasPeriod":"1.00:00:00","sasAction":"Warn"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	redisGot := result(t, snap, redisAuth.ID)
	if redisGot.Status != Fail || redisGot.WrongTotal != 1 || redisGot.Wrong[0].Name != "redis-bad" || redisGot.UnsureTotal != 1 || redisGot.Unsure[0].Name != "redis-blank" {
		t.Errorf("%s: unexpected finding %+v", redisAuth.ID, redisGot)
	}
	sasGot := result(t, snap, storageSASPolicy.ID)
	if sasGot.Status != Fail || sasGot.WrongTotal != 3 || sasGot.UnsureTotal != 2 {
		t.Errorf("%s: unexpected finding %+v", storageSASPolicy.ID, sasGot)
	}

	// 403 returns NotKnown.
	fFail := newFakeAzure(t)
	fFail.fails["microsoft.cache/redis"] = http.StatusForbidden
	fFail.fails["microsoft.storage/storageaccounts"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{redisAuth.ID, storageSASPolicy.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s on 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureDefenderContactsAndOSSDBGeoBackupChecks(t *testing.T) {
	t.Run("OSS DB geo-redundant backups", func(t *testing.T) {
		f := newFakeAzure(t)
		f.rows["microsoft.dbforpostgresql/flexibleservers"] = strings.Join([]string{
			`{"name":"pg-geo-on","group":"rg1","subscription":"s1","geoRedundantBackup":"Enabled"}`,
			`{"name":"pg-geo-off","group":"rg1","subscription":"s1","geoRedundantBackup":"Disabled"}`,
			`{"name":"pg-geo-missing","group":"rg1","subscription":"s1"}`,
			`{"name":"pg-geo-weird","group":"rg1","subscription":"s1","geoRedundantBackup":"Custom"}`,
		}, ",")
		snap, err := f.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		got := result(t, snap, ossDBGeoBackup.ID)
		if got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "pg-geo-off" || got.UnsureTotal != 2 {
			t.Fatalf("%s: unexpected finding %+v", ossDBGeoBackup.ID, got)
		}
	})

	for _, tc := range []struct {
		name string
		rows string
		want string
	}{
		{"missing contact fails", ``, Fail},
		{"disabled contact fails", `{"name":"default","subscription":"s1","contactEnabled":false,"contactEmails":"sec@example.org","notifySources":[{"sourceType":"Alert","minimalSeverity":"High"}]}`, Fail},
		{"no email and no role fails", `{"name":"default","subscription":"s1","contactEnabled":true,"contactEmails":"","notifySources":[{"sourceType":"Alert","minimalSeverity":"High"}]}`, Fail},
		{"modern notificationsSources Alert High passes", `{"name":"default","subscription":"s1","contactEnabled":true,"contactEmails":"sec@example.org","notifySources":[{"sourceType":"Alert","minimalSeverity":"High"}]}`, Pass},
		{"modern notificationsSources Alert Low passes", `{"name":"default","subscription":"s1","contactEnabled":true,"contactEmails":"sec@example.org","notifySources":[{"sourceType":"Alert","minimalSeverity":"Low"}]}`, Pass},
		{"empty notificationsSources fails", `{"name":"default","subscription":"s1","contactEnabled":true,"contactEmails":"sec@example.org","notifySources":[]}`, Fail},
		{"legacy alertNotifications On High passes", `{"name":"default","subscription":"s1","contactEmails":"sec@example.org","alertState":"On","alertMinSev":"High"}`, Pass},
		{"legacy alertNotifications Off fails", `{"name":"default","subscription":"s1","contactEmails":"sec@example.org","alertState":"Off","alertMinSev":"High"}`, Fail},
		{"owner role without email passes with Alert High", `{"name":"default","subscription":"s1","contactEnabled":true,"roleNotifyState":"On","notifyRoles":["Owner"],"notifySources":[{"sourceType":"Alert","minimalSeverity":"Medium"}]}`, Pass},
		{"omitted notification fields is not_known", `{"name":"default","subscription":"s1","contactEnabled":true,"contactEmails":"sec@example.org"}`, NotKnown},
	} {
		t.Run("contacts/"+tc.name, func(t *testing.T) {
			f := newFakeAzure(t)
			if tc.rows != "" {
				f.rows["microsoft.security/securitycontacts"] = tc.rows
			}
			snap, err := f.read(t, "right")
			if err != nil {
				t.Fatal(err)
			}
			if got := result(t, snap, defenderContacts.ID); got.Status != tc.want {
				t.Fatalf("%s: got %s (%+v), want %s", tc.name, got.Status, got, tc.want)
			}
		})
	}

	t.Run("403 returns NotKnown", func(t *testing.T) {
		fFail := newFakeAzure(t)
		fFail.fails["microsoft.security/securitycontacts"] = http.StatusForbidden
		snapFail, err := fFail.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		if got := result(t, snapFail, defenderContacts.ID); got.Status != NotKnown {
			t.Fatalf("%s on 403: got %s, want not_known", defenderContacts.ID, got.Status)
		}
	})
}

func TestAzureDefenderSettingsAndActivityLogAlerts(t *testing.T) {
	t.Run("defender integration settings pass, fail and unknown", func(t *testing.T) {
		f := newFakeAzure(t)
		f.rows["microsoft.security/settings"] = strings.Join([]string{
			`{"name":"WDATP","subscription":"s1","enabled":true}`,
			`{"name":"MCAS","subscription":"s1","enabled":false}`,
		}, ",")
		snap, err := f.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		if got := result(t, snap, defenderMDE.ID); got.Status != Pass {
			t.Errorf("MDE: got %s (%+v), want pass", got.Status, got)
		}
		if got := result(t, snap, defenderMDA.ID); got.Status != Fail {
			t.Errorf("MDA: got %s (%+v), want fail", got.Status, got)
		}

		fEmpty := newFakeAzure(t)
		snapEmpty, err := fEmpty.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{defenderMDE.ID, defenderMDA.ID} {
			if got := result(t, snapEmpty, id); got.Status != NotKnown {
				t.Errorf("%s omitted: got %s, want not_known", id, got.Status)
			}
		}

		fFail := newFakeAzure(t)
		fFail.fails["microsoft.security/settings"] = http.StatusForbidden
		snapFail, err := fFail.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		for _, id := range []string{defenderMDE.ID, defenderMDA.ID} {
			if got := result(t, snapFail, id); got.Status != NotKnown {
				t.Errorf("%s 403: got %s, want not_known", id, got.Status)
			}
		}
	})

	alertJSON := func(enabled bool, scope, ag, cond string) string {
		return fmt.Sprintf(`{"name":"a","subscription":"s1","enabled":%v,"scopes":[%q],"actionGroups":[%s],"alertCondition":%s}`, enabled, scope, ag, cond)
	}
	const ag = `{"actionGroupId":"/subscriptions/s1/resourceGroups/rg/providers/microsoft.insights/actionGroups/ag1"}`
	const subScope = "/subscriptions/s1"
	const combinedCond = `{"allOf":[{"field":"category","equals":"Administrative"},{"anyOf":[` +
		`{"field":"operationName","equals":"Microsoft.Authorization/policyAssignments/write"},` +
		`{"field":"operationName","equals":"Microsoft.Network/networkSecurityGroups/write"},` +
		`{"field":"operationName","equals":"Microsoft.Security/securitySolutions/write"},` +
		`{"field":"operationName","equals":"Microsoft.Sql/servers/firewallRules/write"}]}]}`
	const broadAdmin = `{"allOf":[{"field":"category","equals":"Administrative"}]}`

	for _, tc := range []struct {
		name string
		rows string
		want string
	}{
		{"no alerts fails", ``, Fail},
		{"combined anyOf passes", alertJSON(true, subScope, ag, combinedCond), Pass},
		{"broad Administrative alert passes", alertJSON(true, subScope, ag, broadAdmin), Pass},
		{"disabled alert fails", alertJSON(false, subScope, ag, combinedCond), Fail},
		{"missing action group fails", alertJSON(true, subScope, ``, combinedCond), Fail},
		{"resource-group scope fails", alertJSON(true, subScope+"/resourceGroups/rg1", ag, combinedCond), Fail},
		{"wrong category fails", alertJSON(true, subScope, ag, `{"allOf":[{"field":"category","equals":"ServiceHealth"}]}`), Fail},
		{"partial coverage fails listing missing", alertJSON(true, subScope, ag, `{"allOf":[{"field":"category","equals":"Administrative"},{"field":"operationName","equals":"Microsoft.Authorization/policyAssignments/write"}]}`), Fail},
		{"four separate single-op alerts pass", strings.Join([]string{
			alertJSON(true, subScope, ag, `{"allOf":[{"field":"category","equals":"Administrative"},{"field":"operationName","equals":"Microsoft.Authorization/policyAssignments/write"}]}`),
			alertJSON(true, subScope, ag, `{"allOf":[{"field":"category","equals":"Administrative"},{"field":"operationName","equals":"Microsoft.Network/networkSecurityGroups/write"}]}`),
			alertJSON(true, subScope, ag, `{"allOf":[{"field":"category","equals":"Administrative"},{"field":"operationName","equals":"Microsoft.Security/securitySolutions/write"}]}`),
			alertJSON(true, subScope, ag, `{"allOf":[{"field":"category","equals":"Administrative"},{"field":"operationName","equals":"Microsoft.Sql/servers/firewallRules/write"}]}`),
		}, ","), Pass},
	} {
		t.Run("alerts/"+tc.name, func(t *testing.T) {
			f := newFakeAzure(t)
			if tc.rows != "" {
				f.rows["microsoft.insights/activitylogalerts"] = tc.rows
			}
			snap, err := f.read(t, "right")
			if err != nil {
				t.Fatal(err)
			}
			got := result(t, snap, activityLogAlerts.ID)
			if got.Status != tc.want {
				t.Fatalf("%s: got %s (%+v), want %s", tc.name, got.Status, got, tc.want)
			}
			if tc.name == "partial coverage fails listing missing" && !strings.Contains(got.Wrong[0].Note, "NSG changes") {
				t.Fatalf("expected missing NSG changes in note, got %q", got.Wrong[0].Note)
			}
		})
	}

	t.Run("alerts 403 returns NotKnown", func(t *testing.T) {
		fFail := newFakeAzure(t)
		fFail.fails["microsoft.insights/activitylogalerts"] = http.StatusForbidden
		snapFail, err := fFail.read(t, "right")
		if err != nil {
			t.Fatal(err)
		}
		if got := result(t, snapFail, activityLogAlerts.ID); got.Status != NotKnown {
			t.Fatalf("expected not_known on 403, got %s", got.Status)
		}
	})
}

func TestAzureStorageKeyRotationInfraEncryptionAndSQLOutbound(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.storage/storageaccounts"] = strings.Join([]string{
		`{"name":"st-nokeys","group":"rg1","subscription":"s1","keys":false,"infraEncryption":true}`,
		`{"name":"st-90d","group":"rg1","subscription":"s1","keys":true,"keyExpirationDays":90,"infraEncryption":false}`,
		`{"name":"st-91d","group":"rg1","subscription":"s1","keys":true,"keyExpirationDays":91}`,
		`{"name":"st-unset","group":"rg1","subscription":"s1","keys":true}`,
		`{"name":"st-zero","group":"rg1","subscription":"s1","keys":true,"keyExpirationDays":0}`,
	}, ",")
	f.rows["microsoft.sql/servers"] = strings.Join([]string{
		`{"name":"sql-on","group":"rg1","subscription":"s1","restrictOutbound":"Enabled"}`,
		`{"name":"sql-off","group":"rg1","subscription":"s1","restrictOutbound":"Disabled"}`,
		`{"name":"sql-empty","group":"rg1","subscription":"s1"}`,
		`{"name":"sql-weird","group":"rg1","subscription":"s1","restrictOutbound":"Custom"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, storageKeyRotation.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", storageKeyRotation.ID, got)
	}
	if got := result(t, snap, storageInfraEncryption.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "st-90d" || got.UnsureTotal != 3 {
		t.Errorf("%s: unexpected finding %+v", storageInfraEncryption.ID, got)
	}
	if got := result(t, snap, sqlOutbound.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "sql-off" || got.UnsureTotal != 2 {
		t.Errorf("%s: unexpected finding %+v", sqlOutbound.ID, got)
	}

	fFail := newFakeAzure(t)
	fFail.fails["microsoft.storage/storageaccounts"] = http.StatusForbidden
	fFail.fails["microsoft.sql/servers"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{storageKeyRotation.ID, storageInfraEncryption.ID, sqlOutbound.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureOSSDBFirewallAndACIPublic(t *testing.T) {
	const pgOpenID = "/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg-open"
	const pgClosedID = "/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg-closed"
	f := newFakeAzure(t)
	f.rows["microsoft.dbforpostgresql/flexibleservers"] = strings.Join([]string{
		`{"id":"` + pgOpenID + `","name":"pg-open","group":"rg1","subscription":"s1","network":"Enabled"}`,
		`{"id":"` + pgClosedID + `","name":"pg-closed","group":"rg1","subscription":"s1","network":"Disabled"}`,
	}, ",")
	f.rows["microsoft.dbforpostgresql/flexibleservers/firewallrules"] = strings.Join([]string{
		`{"id":"` + pgOpenID + `/firewallRules/allow-azure","name":"allow-azure","group":"rg1","subscription":"s1","startIp":"0.0.0.0","endIp":"0.0.0.0"}`,
		`{"id":"` + pgOpenID + `/firewallRules/allow-world","name":"allow-world","group":"rg1","subscription":"s1","startIp":"0.0.0.0","endIp":"255.255.255.255"}`,
		`{"id":"` + pgOpenID + `/firewallRules/allow-office","name":"allow-office","group":"rg1","subscription":"s1","startIp":"203.0.113.10","endIp":"203.0.113.10"}`,
		`{"id":"` + pgOpenID + `/firewallRules/bad-ip","name":"bad-ip","group":"rg1","subscription":"s1","startIp":"bad","endIp":"bad"}`,
		`{"id":"` + pgClosedID + `/firewallRules/ignored","name":"ignored","group":"rg1","subscription":"s1","startIp":"0.0.0.0","endIp":"255.255.255.255"}`,
	}, ",")
	f.rows["microsoft.containerinstance/containergroups"] = strings.Join([]string{
		`{"name":"aci-pub","group":"rg1","subscription":"s1","hasIPAddress":true,"ipAddressType":"Public"}`,
		`{"name":"aci-priv","group":"rg1","subscription":"s1","hasIPAddress":true,"ipAddressType":"Private"}`,
		`{"name":"aci-none","group":"rg1","subscription":"s1","hasIPAddress":false}`,
		`{"name":"aci-unknown","group":"rg1","subscription":"s1","hasIPAddress":true}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, ossDBFirewall.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", ossDBFirewall.ID, got)
	}
	if got := result(t, snap, aciPublic.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "aci-pub" || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", aciPublic.ID, got)
	}

	fFail := newFakeAzure(t)
	fFail.fails["microsoft.dbforpostgresql/flexibleservers/firewallrules"] = http.StatusForbidden
	fFail.fails["microsoft.containerinstance/containergroups"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{ossDBFirewall.ID, aciPublic.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureDiskSnapshots(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.compute/snapshots"] = strings.Join([]string{
		`{"name":"snap-good-deny","group":"rg1","subscription":"s1","netPolicy":"DenyAll","dataAccessAuthMode":"AzureActiveDirectory"}`,
		`{"name":"snap-good-priv","group":"rg1","subscription":"s1","netPolicy":"AllowPrivate","dataAccessAuthMode":"AzureActiveDirectory"}`,
		`{"name":"snap-bad","group":"rg1","subscription":"s1","netPolicy":"AllowAll","dataAccessAuthMode":"None"}`,
		`{"name":"snap-unknown","group":"rg1","subscription":"s1"}`,
	}, ",")
	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, snapshotPublic.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "snap-bad" || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", snapshotPublic.ID, got)
	}
	if got := result(t, snap, snapshotEntraAuth.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "snap-bad" || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", snapshotEntraAuth.ID, got)
	}

	fPass := newFakeAzure(t)
	fPass.rows["microsoft.compute/snapshots"] = `{"name":"snap-hardened","group":"rg1","subscription":"s1","netPolicy":"DenyAll","dataAccessAuthMode":"AzureActiveDirectory"}`
	snapPass, err := fPass.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{snapshotPublic.ID, snapshotEntraAuth.ID} {
		if got := result(t, snapPass, id); got.Status != Pass {
			t.Errorf("%s hardened: got %s, want pass", id, got.Status)
		}
	}

	fEmpty := newFakeAzure(t)
	snapEmpty, err := fEmpty.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{snapshotPublic.ID, snapshotEntraAuth.ID} {
		if got := result(t, snapEmpty, id); got.Status != Nothing {
			t.Errorf("%s empty: got %s, want nothing", id, got.Status)
		}
	}

	fFail := newFakeAzure(t)
	fFail.fails["microsoft.compute/snapshots"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{snapshotPublic.ID, snapshotEntraAuth.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureWebCORSAndAIOutbound(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.web/sites"] = strings.Join([]string{
		`{"name":"app-wild-creds","group":"rg1","subscription":"s1","hasSiteConfig":true,"corsOrigins":["https://ok.example","*"],"corsCreds":true}`,
		`{"name":"app-wild","group":"rg1","subscription":"s1","hasSiteConfig":true,"corsOrigins":["*"],"corsCreds":false}`,
		`{"name":"app-ok-list","group":"rg1","subscription":"s1","hasSiteConfig":true,"corsOrigins":["https://portal.example"]}`,
		`{"name":"app-ok-empty","group":"rg1","subscription":"s1","hasSiteConfig":true,"corsOrigins":[]}`,
		`{"name":"app-unknown","group":"rg1","subscription":"s1","hasSiteConfig":false}`,
	}, ",")
	f.rows["microsoft.cognitiveservices/accounts"] = strings.Join([]string{
		`{"name":"ai-good","group":"rg1","subscription":"s1","restrictOutboundBool":true}`,
		`{"name":"ai-bad","group":"rg1","subscription":"s1","restrictOutboundBool":false}`,
		`{"name":"ai-unknown","group":"rg1","subscription":"s1"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, webCORS.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", webCORS.ID, got)
	} else {
		joined := ""
		for _, w := range got.Wrong {
			joined += w.Name + ":" + w.Note + " "
		}
		if !strings.Contains(joined, "with credentials") {
			t.Errorf("%s: expected credentials note, got %q", webCORS.ID, joined)
		}
	}
	if got := result(t, snap, aiOutbound.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "ai-bad" || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", aiOutbound.ID, got)
	}

	fFail := newFakeAzure(t)
	fFail.fails["microsoft.web/sites"] = http.StatusForbidden
	fFail.fails["microsoft.cognitiveservices/accounts"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{webCORS.ID, aiOutbound.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureSubnetNoNSGAndAMLManagedNetwork(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.network/virtualnetworks"] = strings.Join([]string{
		`{"name":"vnet-good","group":"rg1","subscription":"s1","hasSubnets":true,"subnets":[{"id":"/sub/s1/subnets/app","name":"app","properties":{"networkSecurityGroup":{"id":"/nsg/app"}}},{"id":"/sub/s1/subnets/GatewaySubnet","name":"GatewaySubnet","properties":{}},{"id":"/sub/s1/subnets/AzureFirewallSubnet","properties":{}},{"id":"/sub/s1/subnets/AzureFirewallManagementSubnet","properties":{}},{"id":"/sub/s1/subnets/RouteServerSubnet","properties":{}}]}`,
		`{"name":"vnet-bad","group":"rg1","subscription":"s1","hasSubnets":true,"subnets":[{"id":"/sub/s1/subnets/data","name":"data","properties":{}}]}`,
		`{"name":"vnet-unknown","group":"rg1","subscription":"s1","hasSubnets":false,"subnets":[]}`,
		`{"name":"vnet-empty","group":"rg1","subscription":"s1","hasSubnets":true,"subnets":[]}`,
	}, ",")
	f.rows["microsoft.machinelearningservices/workspaces"] = strings.Join([]string{
		`{"name":"aml-good","group":"rg1","subscription":"s1","isolationMode":"AllowOnlyApprovedOutbound"}`,
		`{"name":"aml-disabled","group":"rg1","subscription":"s1","isolationMode":"Disabled"}`,
		`{"name":"aml-internet","group":"rg1","subscription":"s1","isolationMode":"AllowInternetOutbound"}`,
		`{"name":"aml-unknown","group":"rg1","subscription":"s1"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, subnetNoNSG.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "vnet-bad" || !strings.Contains(got.Wrong[0].Note, "data") || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", subnetNoNSG.ID, got)
	}
	if got := result(t, snap, amlManagedNet.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", amlManagedNet.ID, got)
	}

	fFail := newFakeAzure(t)
	fFail.fails["microsoft.network/virtualnetworks"] = http.StatusForbidden
	fFail.fails["microsoft.machinelearningservices/workspaces"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{subnetNoNSG.ID, amlManagedNet.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureVMPatchModeAndVMSSAutoUpgrade(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.compute/virtualmachines"] = strings.Join([]string{
		`{"name":"vm-win-plat","group":"rg1","subscription":"s1","osType":"Windows","hasWindowsConfig":true,"winPatchMode":"AutomaticByPlatform","winAutoUpdates":false}`,
		`{"name":"vm-win-os-ok","group":"rg1","subscription":"s1","osType":"Windows","hasWindowsConfig":true,"winPatchMode":"AutomaticByOS","winAutoUpdates":true}`,
		`{"name":"vm-win-os-off","group":"rg1","subscription":"s1","osType":"Windows","hasWindowsConfig":true,"winPatchMode":"AutomaticByOS","winAutoUpdates":false}`,
		`{"name":"vm-win-manual","group":"rg1","subscription":"s1","osType":"Windows","hasWindowsConfig":true,"winPatchMode":"Manual","winAutoUpdates":true}`,
		`{"name":"vm-win-unknown","group":"rg1","subscription":"s1","osType":"Windows","hasWindowsConfig":true}`,
		`{"name":"vm-win-weird","group":"rg1","subscription":"s1","osType":"Windows","hasWindowsConfig":true,"winPatchMode":"ImageDefault"}`,
		`{"name":"vm-linux","group":"rg1","subscription":"s1","osType":"Linux","hasLinuxConfig":true,"disablePasswordAuth":true}`,
	}, ",")
	f.rows["microsoft.compute/virtualmachinescalesets"] = strings.Join([]string{
		`{"name":"vmss-ok","group":"rg1","subscription":"s1","osType":"Linux","autoOSUpgrade":true}`,
		`{"name":"vmss-off","group":"rg1","subscription":"s1","osType":"Linux","autoOSUpgrade":false}`,
		`{"name":"vmss-unknown","group":"rg1","subscription":"s1","osType":"Linux"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, vmPatchMode.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 2 {
		t.Errorf("%s: unexpected finding %+v", vmPatchMode.ID, got)
	}
	if got := result(t, snap, vmssAutoUpgrade.ID); got.Status != Fail || got.WrongTotal != 1 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", vmssAutoUpgrade.ID, got)
	}

	fLinux := newFakeAzure(t)
	fLinux.rows["microsoft.compute/virtualmachines"] = `{"name":"vm-linux","group":"rg1","subscription":"s1","osType":"Linux","hasLinuxConfig":true,"disablePasswordAuth":true}`
	snapLinux, err := fLinux.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snapLinux, vmPatchMode.ID); got.Status != Nothing {
		t.Errorf("%s linux-only: got %s, want not_applicable", vmPatchMode.ID, got.Status)
	}

	fFail := newFakeAzure(t)
	fFail.fails["microsoft.compute/virtualmachines"] = http.StatusForbidden
	fFail.fails["microsoft.compute/virtualmachinescalesets"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{vmPatchMode.ID, vmssAutoUpgrade.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureAKSRunCommandNodePublicIPAndSynapseExfiltration(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.containerservice/managedclusters"] = strings.Join([]string{
		`{"name":"aks-good","group":"rg1","subscription":"s1","disableRunCommand":true,"hasAgentPools":true,"agentPools":[{"name":"system","enableNodePublicIP":false}]}`,
		`{"name":"aks-bad","group":"rg1","subscription":"s1","disableRunCommand":false,"hasAgentPools":true,"agentPools":[{"name":"system","enableNodePublicIP":false},{"name":"publicpool","enableNodePublicIP":true}]}`,
		`{"name":"aks-unknown","group":"rg1","subscription":"s1","hasAgentPools":false,"agentPools":[]}`,
	}, ",")
	f.rows["microsoft.synapse/workspaces"] = strings.Join([]string{
		`{"name":"syn-good","group":"rg1","subscription":"s1","managedVNet":"default","preventExfil":true}`,
		`{"name":"syn-bad","group":"rg1","subscription":"s1","managedVNet":"default","preventExfil":false}`,
		`{"name":"syn-unknown","group":"rg1","subscription":"s1","managedVNet":""}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, aksRunCommand.ID); got.Status != Fail || got.WrongTotal != 1 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", aksRunCommand.ID, got)
	}
	if got := result(t, snap, aksNodePublicIP.ID); got.Status != Fail || got.WrongTotal != 1 || !strings.Contains(got.Wrong[0].Note, "publicpool") || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", aksNodePublicIP.ID, got)
	}
	if got := result(t, snap, synapseExfiltration.ID); got.Status != Fail || got.WrongTotal != 1 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", synapseExfiltration.ID, got)
	}

	fFail := newFakeAzure(t)
	fFail.fails["microsoft.containerservice/managedclusters"] = http.StatusForbidden
	fFail.fails["microsoft.synapse/workspaces"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{aksRunCommand.ID, aksNodePublicIP.ID, synapseExfiltration.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureAKSHTTPRoutingAppConfigPurgeAndKustoOutbound(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.containerservice/managedclusters"] = strings.Join([]string{
		`{"name":"aks-off","group":"rg1","subscription":"s1","hasAddonProfiles":true,"httpRouting":false}`,
		`{"name":"aks-empty","group":"rg1","subscription":"s1","hasAddonProfiles":true}`,
		`{"name":"aks-on","group":"rg1","subscription":"s1","hasAddonProfiles":true,"httpRouting":true}`,
		`{"name":"aks-unknown","group":"rg1","subscription":"s1","hasAddonProfiles":false}`,
	}, ",")
	f.rows["microsoft.appconfiguration/configurationstores"] = strings.Join([]string{
		`{"name":"appcs-good","group":"rg1","subscription":"s1","purge":true}`,
		`{"name":"appcs-bad","group":"rg1","subscription":"s1","purge":false}`,
		`{"name":"appcs-unknown","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.kusto/clusters"] = strings.Join([]string{
		`{"name":"kusto-good","group":"rg1","subscription":"s1","restrictOutbound":"Enabled"}`,
		`{"name":"kusto-bad","group":"rg1","subscription":"s1","restrictOutbound":"Disabled"}`,
		`{"name":"kusto-unknown","group":"rg1","subscription":"s1","restrictOutbound":""}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, aksHTTPRouting.ID); got.Status != Fail || got.WrongTotal != 1 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", aksHTTPRouting.ID, got)
	}
	if got := result(t, snap, appConfigPurge.ID); got.Status != Fail || got.WrongTotal != 1 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", appConfigPurge.ID, got)
	}
	if got := result(t, snap, kustoOutbound.ID); got.Status != Fail || got.WrongTotal != 1 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", kustoOutbound.ID, got)
	}

	fFail := newFakeAzure(t)
	fFail.fails["microsoft.containerservice/managedclusters"] = http.StatusForbidden
	fFail.fails["microsoft.appconfiguration/configurationstores"] = http.StatusForbidden
	fFail.fails["microsoft.kusto/clusters"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{aksHTTPRouting.ID, appConfigPurge.ID, kustoOutbound.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureAKSNodeOSUpgradeImageCleanerAndCosmosBackup(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.containerservice/managedclusters"] = strings.Join([]string{
		`{"name":"aks-good-img","group":"rg1","subscription":"s1","nodeOSUpgrade":"NodeImage","imageCleaner":true}`,
		`{"name":"aks-good-sec","group":"rg1","subscription":"s1","nodeOSUpgrade":"SecurityPatch","imageCleaner":true}`,
		`{"name":"aks-bad-none","group":"rg1","subscription":"s1","nodeOSUpgrade":"None","imageCleaner":false}`,
		`{"name":"aks-bad-unmanaged","group":"rg1","subscription":"s1","nodeOSUpgrade":"Unmanaged","imageCleaner":false}`,
		`{"name":"aks-unknown","group":"rg1","subscription":"s1","nodeOSUpgrade":""}`,
	}, ",")
	f.rows["microsoft.documentdb/databaseaccounts"] = strings.Join([]string{
		`{"name":"cosmos-good","group":"rg1","subscription":"s1","backupPolicyType":"Continuous"}`,
		`{"name":"cosmos-bad","group":"rg1","subscription":"s1","backupPolicyType":"Periodic"}`,
		`{"name":"cosmos-unknown","group":"rg1","subscription":"s1","backupPolicyType":""}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, aksNodeOSUpgrade.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", aksNodeOSUpgrade.ID, got)
	}
	if got := result(t, snap, aksImageCleaner.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", aksImageCleaner.ID, got)
	}
	if got := result(t, snap, cosmosContinuousBackup.ID); got.Status != Fail || got.WrongTotal != 1 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", cosmosContinuousBackup.ID, got)
	}

	fFail := newFakeAzure(t)
	fFail.fails["microsoft.containerservice/managedclusters"] = http.StatusForbidden
	fFail.fails["microsoft.documentdb/databaseaccounts"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{aksNodeOSUpgrade.ID, aksImageCleaner.ID, cosmosContinuousBackup.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureBastionLinkLinuxPatchAndManagedDisk(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.network/bastionhosts"] = strings.Join([]string{
		`{"name":"bas-good","group":"rg1","subscription":"s1","shareableLink":false}`,
		`{"name":"bas-bad","group":"rg1","subscription":"s1","shareableLink":true}`,
		`{"name":"bas-unknown","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.compute/virtualmachines"] = strings.Join([]string{
		`{"name":"vm-lnx-good","group":"rg1","subscription":"s1","osType":"Linux","hasLinuxConfig":true,"linuxPatchMode":"AutomaticByPlatform","osManagedDisk":"/subscriptions/s1/disks/d1"}`,
		`{"name":"vm-lnx-bad","group":"rg1","subscription":"s1","osType":"Linux","hasLinuxConfig":true,"linuxPatchMode":"ImageDefault","osDiskVhd":"https://acct.blob.core.windows.net/vhds/os.vhd"}`,
		`{"name":"vm-lnx-unknown","group":"rg1","subscription":"s1","osType":"Linux","hasLinuxConfig":true,"linuxPatchMode":""}`,
		`{"name":"vm-win-skip","group":"rg1","subscription":"s1","osType":"Windows","hasWindowsConfig":true,"osManagedDisk":"/subscriptions/s1/disks/d2"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, bastionShareableLink.ID); got.Status != Fail || got.WrongTotal != 1 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", bastionShareableLink.ID, got)
	}
	if got := result(t, snap, vmLinuxPatchMode.ID); got.Status != Fail || got.WrongTotal != 1 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", vmLinuxPatchMode.ID, got)
	}
	if got := result(t, snap, vmManagedDisk.ID); got.Status != Fail || got.WrongTotal != 1 || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", vmManagedDisk.ID, got)
	}

	fWin := newFakeAzure(t)
	fWin.rows["microsoft.compute/virtualmachines"] = `{"name":"vm-win-only","group":"rg1","subscription":"s1","osType":"Windows","hasWindowsConfig":true,"osManagedDisk":"/subscriptions/s1/disks/d1"}`
	snapWin, err := fWin.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snapWin, vmLinuxPatchMode.ID); got.Status != Nothing {
		t.Errorf("%s windows-only: got %s, want not_applicable", vmLinuxPatchMode.ID, got.Status)
	}

	fFail := newFakeAzure(t)
	fFail.fails["microsoft.network/bastionhosts"] = http.StatusForbidden
	fFail.fails["microsoft.compute/virtualmachines"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{bastionShareableLink.ID, vmLinuxPatchMode.ID, vmManagedDisk.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureWebBasicAuthVaultRetentionAndRegistrySoftDelete(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.web/sites/basicpublishingcredentialspolicies"] = strings.Join([]string{
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Web/sites/app-open/basicPublishingCredentialsPolicies/ftp","name":"ftp","group":"rg1","subscription":"s1","allowBasicAuth":true}`,
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Web/sites/app-good/basicPublishingCredentialsPolicies/scm","name":"scm","group":"rg1","subscription":"s1","allowBasicAuth":false}`,
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Web/sites/app-null/basicPublishingCredentialsPolicies/ftp","name":"ftp","group":"rg1","subscription":"s1","allowBasicAuth":null}`,
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Web/sites/app-omit/basicPublishingCredentialsPolicies/scm","name":"scm","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.keyvault/vaults"] = strings.Join([]string{
		`{"name":"kv-good","group":"rg1","subscription":"s1","softDelete":true,"softDeleteRetention":90}`,
		`{"name":"kv-short","group":"rg1","subscription":"s1","softDelete":true,"softDeleteRetention":30}`,
		`{"name":"kv-off","group":"rg1","subscription":"s1","softDelete":false,"softDeleteRetention":90}`,
		`{"name":"kv-nosd","group":"rg1","subscription":"s1","softDeleteRetention":90}`,
		`{"name":"kv-noret","group":"rg1","subscription":"s1","softDelete":true}`,
	}, ",")
	f.rows["microsoft.containerregistry/registries"] = strings.Join([]string{
		`{"name":"acr-good","group":"rg1","subscription":"s1","softDeletePolicy":"enabled"}`,
		`{"name":"acr-off","group":"rg1","subscription":"s1","softDeletePolicy":"disabled"}`,
		`{"name":"acr-omit","group":"rg1","subscription":"s1"}`,
		`{"name":"acr-weird","group":"rg1","subscription":"s1","softDeletePolicy":"paused"}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, webBasicAuth.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "app-open/ftp" || got.UnsureTotal != 2 {
		t.Errorf("%s: unexpected finding %+v", webBasicAuth.ID, got)
	}
	if got := result(t, snap, vaultRetention.ID); got.Status != Fail || got.WrongTotal != 2 || got.UnsureTotal != 2 {
		t.Errorf("%s: unexpected finding %+v", vaultRetention.ID, got)
	}
	if got := result(t, snap, registrySoftDelete.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "acr-off" || got.UnsureTotal != 2 {
		t.Errorf("%s: unexpected finding %+v", registrySoftDelete.ID, got)
	}

	if got := webBasicAuthResourceName(azureRow{Name: "site/scm", ID: "/subscriptions/s1/providers/Microsoft.Web/sites/other/basicPublishingCredentialsPolicies/scm"}); got != "site/scm" {
		t.Errorf("webBasicAuthResourceName with slash = %q, want site/scm", got)
	}
	if got := webBasicAuthResourceName(azureRow{Name: "ftp", ID: "/subscriptions/s1/providers/Microsoft.Web/other"}); got != "ftp" {
		t.Errorf("webBasicAuthResourceName without sites marker = %q, want ftp", got)
	}

	fFail := newFakeAzure(t)
	fFail.fails["microsoft.web/sites/basicpublishingcredentialspolicies"] = http.StatusForbidden
	fFail.fails["microsoft.keyvault/vaults"] = http.StatusForbidden
	fFail.fails["microsoft.containerregistry/registries"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{webBasicAuth.ID, vaultRetention.ID, registrySoftDelete.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s 403: got %s, want not_known", id, got.Status)
		}
	}
}

func TestAzureStorageCopyScopeSQLDBGeoBackupAndAPIMCiphers(t *testing.T) {
	f := newFakeAzure(t)
	f.rows["microsoft.storage/storageaccounts"] = strings.Join([]string{
		`{"name":"st-aad","group":"rg1","subscription":"s1","allowedCopyScope":"AAD"}`,
		`{"name":"st-pl","group":"rg1","subscription":"s1","allowedCopyScope":"PrivateLink"}`,
		`{"name":"st-open","group":"rg1","subscription":"s1","allowedCopyScope":""}`,
		`{"name":"st-weird","group":"rg1","subscription":"s1","allowedCopyScope":"Custom"}`,
	}, ",")
	f.rows["microsoft.sql/servers/databases"] = strings.Join([]string{
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-1/databases/db-geo","name":"db-geo","group":"rg1","subscription":"s1","backupRedundancy":"Geo"}`,
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-1/databases/db-gzrs","name":"db-gzrs","group":"rg1","subscription":"s1","backupRedundancy":"GeoZone"}`,
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-1/databases/db-local","name":"db-local","group":"rg1","subscription":"s1","backupRedundancy":"Local"}`,
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-1/databases/db-zone","name":"db-zone","group":"rg1","subscription":"s1","backupRedundancy":"Zone"}`,
		`{"id":"/subscriptions/s1/resourceGroups/rg1/providers/Microsoft.Sql/servers/sql-1/databases/db-blank","name":"db-blank","group":"rg1","subscription":"s1"}`,
	}, ",")
	f.rows["microsoft.apimanagement/service"] = strings.Join([]string{
		`{"name":"apim-good","group":"rg1","subscription":"s1","customProps":{"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers.TripleDes168":"false","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Ssl30":"false"}}`,
		`{"name":"apim-3des","group":"rg1","subscription":"s1","customProps":{"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers.TripleDes168":"true","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Ssl30":"false"}}`,
		`{"name":"apim-miss","group":"rg1","subscription":"s1","customProps":{"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers.TripleDes168":"false"}}`,
		`{"name":"apim-weird","group":"rg1","subscription":"s1","customProps":{"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers.TripleDes168":"maybe","Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Ssl30":"false"}}`,
	}, ",")

	snap, err := f.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	if got := result(t, snap, storageCopyScope.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "st-open" || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", storageCopyScope.ID, got)
	}
	if got := result(t, snap, sqlDBGeoBackup.ID); got.Status != Fail || got.WrongTotal != 2 || got.Wrong[0].Name != "sql-1/db-local" || got.UnsureTotal != 1 {
		t.Errorf("%s: unexpected finding %+v", sqlDBGeoBackup.ID, got)
	}
	if got := result(t, snap, apimCiphers.ID); got.Status != Fail || got.WrongTotal != 1 || got.Wrong[0].Name != "apim-3des" || got.UnsureTotal != 2 {
		t.Errorf("%s: unexpected finding %+v", apimCiphers.ID, got)
	}

	if got := sqlDatabaseResourceName(azureRow{Name: "srv/db", ID: "/subscriptions/s1/providers/Microsoft.Sql/servers/other/databases/db"}); got != "srv/db" {
		t.Errorf("sqlDatabaseResourceName with slash = %q, want srv/db", got)
	}
	if got := sqlDatabaseResourceName(azureRow{Name: "db1", ID: "/subscriptions/s1/providers/Microsoft.Sql/other"}); got != "db1" {
		t.Errorf("sqlDatabaseResourceName without servers marker = %q, want db1", got)
	}

	fFail := newFakeAzure(t)
	fFail.fails["microsoft.storage/storageaccounts"] = http.StatusForbidden
	fFail.fails["microsoft.sql/servers/databases"] = http.StatusForbidden
	fFail.fails["microsoft.apimanagement/service"] = http.StatusForbidden
	snapFail, err := fFail.read(t, "right")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{storageCopyScope.ID, sqlDBGeoBackup.ID, apimCiphers.ID} {
		if got := result(t, snapFail, id); got.Status != NotKnown {
			t.Errorf("%s 403: got %s, want not_known", id, got.Status)
		}
	}
}
