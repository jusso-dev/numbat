package cloud

import "time"

func yes(b bool) *bool  { return &b }
func intPtr(n int) *int { return &n }

// sampleAzure is the Azure of the sample organisation. The same checks judge it.
func sampleAzure(now time.Time) *Snapshot {
	const prod, dev = "11111111-0000-4000-8000-000000000001", "11111111-0000-4000-8000-000000000002"
	rule := func(name, access, source, port string, priority int) azureRule {
		r := azureRule{Name: name}
		r.Properties.Access, r.Properties.Direction, r.Properties.Protocol, r.Properties.Source, r.Properties.Port, r.Properties.Priority = access, "Inbound", "Tcp", source, port, priority
		return r
	}
	subnetWeb := azureSubnet{ID: "/subscriptions/" + prod + "/resourceGroups/rg-web/providers/Microsoft.Network/virtualNetworks/vnet-prod/subnets/web", Name: "web"}
	subnetWeb.Properties.NetworkSecurityGroup.ID = "/subscriptions/" + prod + "/resourceGroups/rg-web/providers/Microsoft.Network/networkSecurityGroups/nsg-web"
	nicCfg := azureIPConfig{}
	nicCfg.Properties.Subnet.ID = subnetWeb.ID
	nicCfg.Properties.PublicIPAddress.ID = "/subscriptions/" + prod + "/resourceGroups/rg-web/providers/Microsoft.Network/publicIPAddresses/pip-portal-01"
	nicList := []azureIPConfig{nicCfg}
	d := &azureData{
		subscriptions: map[string]string{prod: "Production", dev: "Development"}, failed: map[string]error{},
		rows: map[string][]azureRow{
			"storage accounts": {
				{Name: "sccspublicforms", Group: "rg-web", Subscription: prod, Public: yes(true), HTTPS: yes(true), CrossTenant: yes(false), OAuthDefault: yes(true), AllowedCopyScope: "AAD", HNSEnabled: yes(false), SASPeriod: "1.00:00:00", SASAction: "Log", KeyExpirationDays: intPtr(90), InfraEncryption: yes(true), TLS: "TLS1_2", Network: "Enabled", Fallback: "Allow"},
				{Name: "sccsrecords", Group: "rg-records", Subscription: prod, Public: yes(false), HTTPS: yes(true), Keys: yes(false), CrossTenant: yes(false), OAuthDefault: yes(true), AllowedCopyScope: "AAD", HNSEnabled: yes(false), InfraEncryption: yes(true), TLS: "TLS1_2", Network: "Enabled", Fallback: "Deny"},
				{Name: "sccsbackup2019", Group: "rg-backup", Subscription: prod, HTTPS: yes(true), CrossTenant: yes(false), OAuthDefault: yes(true), AllowedCopyScope: "AAD", HNSEnabled: yes(false), SASPeriod: "1.00:00:00", SASAction: "Log", KeyExpirationDays: intPtr(90), InfraEncryption: yes(true), TLS: "TLS1_0", Network: "Enabled", Fallback: "Allow"},
				{Name: "devscratch01", Group: "rg-dev", Subscription: dev, Public: yes(true), HTTPS: yes(true), CrossTenant: yes(false), OAuthDefault: yes(true), AllowedCopyScope: "AAD", HNSEnabled: yes(false), SASPeriod: "1.00:00:00", SASAction: "Log", KeyExpirationDays: intPtr(90), InfraEncryption: yes(true), TLS: "TLS1_2", Network: "Enabled", Fallback: "Allow"},
			},
			"managed disks": {
				{Name: "vm-portal-01-osdisk", Group: "rg-web", Subscription: prod, NetPolicy: "DenyAll", DataAccessAuthMode: "AzureActiveDirectory"},
				{Name: "vm-portal-01-datadisk", Group: "rg-web", Subscription: prod, NetPolicy: "AllowPrivate", DataAccessAuthMode: "AzureActiveDirectory"},
			},
			"disk snapshots": {
				{Name: "snap-portal-01-prepatch", Group: "rg-web", Subscription: prod, NetPolicy: "DenyAll", DataAccessAuthMode: "AzureActiveDirectory"},
			},
			"network security groups": {
				{Name: "nsg-web", Group: "rg-web", Subscription: prod, Used: yes(true), Rules: []azureRule{rule("allow-https", "Allow", "Internet", "443", 100)}},
				{Name: "nsg-dev-vm", Group: "rg-dev", Subscription: dev, Used: yes(true), Rules: []azureRule{rule("temp-rdp", "Allow", "*", "3389", 100), rule("sql-from-home", "Allow", "0.0.0.0/0", "1433", 110)}},
				{Name: "nsg-old-test", Group: "rg-dev", Subscription: dev, Used: yes(false), Rules: []azureRule{rule("everything", "Allow", "*", "*", 100)}},
			},
			"virtual networks": {
				{Name: "vnet-prod", Group: "rg-web", Subscription: prod, HasSubnets: yes(true), Subnets: []azureSubnet{subnetWeb}},
			},
			"network interfaces": {
				{Name: "nic-vm-portal-01", Group: "rg-web", Subscription: prod, IPConfigs: &nicList},
			},
			"WAF policies": {
				{ID: "/subscriptions/" + prod + "/resourceGroups/rg-web/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/waf-civic-prod", Name: "waf-civic-prod", Group: "rg-web", Subscription: prod, WAFState: "Enabled", WAFMode: "Prevention"},
			},
			"application gateways": {
				{Name: "agw-civic-prod", Group: "rg-web", Subscription: prod, SKUTier: "WAF_v2", WAFPolicy: "/subscriptions/" + prod + "/resourceGroups/rg-web/providers/Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies/waf-civic-prod", SSLPolicyType: "Predefined", SSLPolicyName: "AppGwSslPolicy20220101S"},
			},
			"Front Door WAF policies": {
				{Name: "fdwaf-civic-edge", Group: "rg-web", Subscription: prod, WAFState: "Enabled", WAFMode: "Prevention"},
			},
			"Azure Firewalls": {
				{Name: "afw-civic-hub", Group: "rg-shared", Subscription: prod, ThreatIntelMode: "Deny"},
			},
			"Bastion hosts": {
				{Name: "bas-civic-hub", Group: "rg-shared", Subscription: prod, ShareableLink: yes(false)},
			},
			"API Management services": {
				{
					Name: "apim-civic-api", Group: "rg-web", Subscription: prod, Network: "Disabled",
					CustomProps: map[string]string{
						"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls10":         "false",
						"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Tls11":         "false",
						"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Protocols.Ssl30":         "false",
						"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls10": "false",
						"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Tls11": "false",
						"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Backend.Protocols.Ssl30": "false",
						"Microsoft.WindowsAzure.ApiManagement.Gateway.Security.Ciphers.TripleDes168":    "false",
					},
				},
			},
			"key vaults": {
				{Name: "kv-sccs-prod", Group: "rg-shared", Subscription: prod, Purge: yes(true), SoftDelete: yes(true), SoftDeleteRetention: intPtr(90), RBAC: yes(true), Network: "Enabled", Fallback: "Deny"},
				{Name: "kv-sccs-dev", Group: "rg-dev", Subscription: dev, Purge: yes(true), SoftDelete: yes(true), SoftDeleteRetention: intPtr(90), RBAC: yes(true), Network: "Enabled"},
			},
			"Managed HSMs": {
				{Name: "mhsm-civic-keys", Group: "rg-shared", Subscription: prod, Purge: yes(true), Network: "Disabled", Fallback: "Deny"},
			},
			"Recovery Services vaults": {
				{Name: "rsv-civic-backup-prod", Group: "rg-backup", Subscription: prod, SoftDeleteState: "AlwaysON", ImmutabilityState: "Locked"},
			},
			"Backup vaults": {
				{Name: "bv-civic-postgres", Group: "rg-backup", Subscription: prod, SoftDeleteState: "AlwaysOn", ImmutabilityState: "Locked"},
			},
			"virtual machines": {
				{Name: "vm-portal-01", Group: "rg-web", Subscription: prod, HostEncryption: yes(true), SecurityType: "TrustedLaunch", SecureBoot: yes(true), VTPM: yes(true), OSType: "Linux", HasLinuxConfig: yes(true), DisablePasswordAuth: yes(true), LinuxPatchMode: "AutomaticByPlatform", OSManagedDisk: "/subscriptions/" + prod + "/resourceGroups/rg-web/providers/Microsoft.Compute/disks/vm-portal-01-osdisk"},
				{Name: "vm-app-win01", Group: "rg-web", Subscription: prod, HostEncryption: yes(true), SecurityType: "TrustedLaunch", SecureBoot: yes(true), VTPM: yes(true), OSType: "Windows", HasWindowsConfig: yes(true), WinPatchMode: "AutomaticByPlatform", OSManagedDisk: "/subscriptions/" + prod + "/resourceGroups/rg-web/providers/Microsoft.Compute/disks/vm-app-win01-osdisk"},
			},
			"virtual machine scale sets":          {{Name: "vmss-portal-web", Group: "rg-web", Subscription: prod, HostEncryption: yes(true), SecurityType: "TrustedLaunch", SecureBoot: yes(true), VTPM: yes(true), OSType: "Linux", DisablePasswordAuth: yes(true), AutoOSUpgrade: yes(true)}},
			"SQL servers":                         {{ID: "/subscriptions/" + prod + "/resourceGroups/rg-web/providers/Microsoft.Sql/servers/sql-citizen-portal", Name: "sql-citizen-portal", Group: "rg-web", Subscription: prod, Network: "Enabled", Entra: yes(true), TLS: "1.2", RestrictOutbound: "Enabled"}},
			"SQL firewall rules":                  {{ID: "/subscriptions/" + prod + "/resourceGroups/rg-web/providers/Microsoft.Sql/servers/sql-citizen-portal/firewallRules/office-gateway", Name: "office-gateway", Group: "rg-web", Subscription: prod, StartIP: "203.0.113.10", EndIP: "203.0.113.10"}},
			"SQL databases":                       {{ID: "/subscriptions/" + prod + "/resourceGroups/rg-web/providers/Microsoft.Sql/servers/sql-citizen-portal/databases/citizen-db", Name: "citizen-db", Group: "rg-web", Subscription: prod, BackupRedundancy: "Geo"}},
			"SQL Managed Instances":               {{Name: "sqlmi-civic-core", Group: "rg-data", Subscription: prod, PublicDataEndpoint: yes(false), Entra: yes(true), TLS: "1.2"}},
			"PostgreSQL and MySQL servers":        {{ID: "/subscriptions/" + prod + "/resourceGroups/rg-data/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg-analytics-prod", Name: "pg-analytics-prod", Group: "rg-data", Subscription: prod, ResourceType: "microsoft.dbforpostgresql/flexibleservers", Network: "Disabled", PGEntraAuth: "Enabled", PGPasswordAuth: "Disabled", BackupRetentionDays: intPtr(14), GeoRedundantBackup: "Enabled"}},
			"PostgreSQL and MySQL firewall rules": {{ID: "/subscriptions/" + prod + "/resourceGroups/rg-data/providers/Microsoft.DBforPostgreSQL/flexibleServers/pg-analytics-prod/firewallRules/office-gateway", Name: "office-gateway", Group: "rg-data", Subscription: prod, StartIP: "203.0.113.20", EndIP: "203.0.113.20"}},
			"Cosmos DB accounts":                  {{Name: "cosmos-citizen-events", Group: "rg-data", Subscription: prod, Network: "Disabled", DisableLocalAuth: yes(true), TLS: "Tls12", DisableMetaWrite: yes(true), BackupPolicyType: "Continuous"}},
			"Redis caches":                        {{Name: "redis-portal-prod", Group: "rg-data", Subscription: prod, NonSSL: yes(false), TLS: "1.2", Network: "Disabled", DisableLocalAuth: yes(true)}},
			"Redis Enterprise clusters":           {{Name: "redise-civic-session", Group: "rg-data", Subscription: prod, TLS: "1.2", Network: "Disabled"}},
			"Virtual Desktop host pools":          {{Name: "vdpool-civic-corp", Group: "rg-vdi", Subscription: prod, Network: "Disabled"}},
			"Virtual Desktop workspaces":          {{Name: "vdws-civic-corp", Group: "rg-vdi", Subscription: prod, Network: "Disabled"}},
			"Service Bus and Event Hubs":          {{Name: "sb-civic-prod", Group: "rg-shared", Subscription: prod, DisableLocalAuth: yes(true), TLS: "1.2", Network: "Disabled"}},
			"Event Grid":                          {{Name: "egt-civic-events", Group: "rg-shared", Subscription: prod, DisableLocalAuth: yes(true), Network: "Disabled"}},
			"Event Grid namespaces":               {{Name: "egns-civic-events", Group: "rg-shared", Subscription: prod, Network: "Disabled"}},
			"container registries":                {{Name: "sccsregistry", Group: "rg-shared", Subscription: prod, Anonymous: yes(false), Admin: yes(false), Network: "Disabled", ExportPolicy: "disabled", SoftDeletePolicy: "enabled"}},
			"AKS clusters":                        {{Name: "aks-civic-prod", Group: "rg-shared", Subscription: prod, RBAC: yes(true), DisableLocalAuth: yes(true), PrivateCluster: yes(true), DisableRunCommand: yes(true), HasAgentPools: yes(true), AgentPools: []azureAKSAgentPool{{Name: "system", EnableNodePublicIP: yes(false)}}, NetPolicy: "cilium", AzurePolicy: yes(true), HasAddonProfiles: yes(true), HTTPRouting: yes(false), AADManaged: yes(true), AzureRBAC: yes(true), UpgradeChannel: "stable", NodeOSUpgrade: "NodeImage", ImageCleaner: yes(true), OIDCEnabled: yes(true), WorkloadIdentity: yes(true), DefenderSensor: yes(true)}},
			"Container Apps":                      {{Name: "ca-citizen-api", Group: "rg-web", Subscription: prod, HasIngress: yes(true), AllowInsecure: yes(false)}},
			"Container Apps environments":         {{Name: "cae-civic-prod", Group: "rg-web", Subscription: prod, Network: "Disabled"}},
			"Container Instances":                 {{Name: "aci-civic-worker", Group: "rg-shared", Subscription: prod, HasIPAddress: yes(true), IPAddressType: "Private"}},
			"web apps": {
				{Name: "citizen-portal", Group: "rg-web", Subscription: prod, HTTPS: yes(true), TLS: "1.2", ScmTLS: "1.2", FTPS: "Disabled", RemoteDebug: yes(false), HasSiteConfig: yes(true), CORSOrigins: []string{"https://portal.southerncross.gov.au"}},
				{Name: "forms-preview", Group: "rg-dev", Subscription: dev, HTTPS: yes(true), TLS: "1.2", ScmTLS: "1.2", FTPS: "FtpsOnly", RemoteDebug: yes(false), HasSiteConfig: yes(true), CORSOrigins: []string{"https://portal.southerncross.gov.au"}},
			},
			"web app basic auth": {
				{ID: "/subscriptions/" + prod + "/resourceGroups/rg-web/providers/Microsoft.Web/sites/citizen-portal/basicPublishingCredentialsPolicies/ftp", Name: "ftp", Group: "rg-web", Subscription: prod, AllowBasicAuth: yes(false)},
				{ID: "/subscriptions/" + prod + "/resourceGroups/rg-web/providers/Microsoft.Web/sites/citizen-portal/basicPublishingCredentialsPolicies/scm", Name: "scm", Group: "rg-web", Subscription: prod, AllowBasicAuth: yes(false)},
				{ID: "/subscriptions/" + dev + "/resourceGroups/rg-dev/providers/Microsoft.Web/sites/forms-preview/basicPublishingCredentialsPolicies/ftp", Name: "ftp", Group: "rg-dev", Subscription: dev, AllowBasicAuth: yes(false)},
				{ID: "/subscriptions/" + dev + "/resourceGroups/rg-dev/providers/Microsoft.Web/sites/forms-preview/basicPublishingCredentialsPolicies/scm", Name: "scm", Group: "rg-dev", Subscription: dev, AllowBasicAuth: yes(false)},
			},
			"Static Web Apps":     {{Name: "stapp-civic-intranet", Group: "rg-web", Subscription: prod, Network: "Disabled"}},
			"Automation accounts": {{Name: "aa-civic-ops", Group: "rg-shared", Subscription: prod, DisableLocalAuth: yes(true), PublicAccess: yes(false)}},
			"Logic Apps": {{
				Name:             "la-civic-alerts",
				Group:            "rg-shared",
				Subscription:     prod,
				WorkflowState:    "Enabled",
				WorkflowTriggers: map[string]azureLogicTrigger{"manual": {Type: "Request", Kind: "Http"}},
				TriggerAccess: &azureLogicTriggerAccess{
					AllowedCallerIPAddresses: &[]struct {
						AddressRange string `json:"addressRange"`
					}{{AddressRange: "203.0.113.0/24"}},
				},
			}},
			"AI services":                 {{Name: "oai-civic-assistant", Group: "rg-shared", Subscription: prod, DisableLocalAuth: yes(true), Network: "Disabled", RestrictOutboundBool: yes(true)}},
			"Bot services":                {{Name: "bot-civic-helpdesk", Group: "rg-shared", Subscription: prod, DisableLocalAuth: yes(true), Network: "Disabled"}},
			"AI Search services":          {{Name: "srch-civic-docs", Group: "rg-shared", Subscription: prod, DisableLocalAuth: yes(true), Network: "Disabled"}},
			"App Configuration stores":    {{Name: "appcs-civic-prod", Group: "rg-shared", Subscription: prod, DisableLocalAuth: yes(true), Network: "Disabled", Purge: yes(true)}},
			"Data Factories":              {{Name: "adf-civic-reporting", Group: "rg-data", Subscription: prod, Network: "Disabled"}},
			"Machine Learning workspaces": {{Name: "aml-civic-forecast", Group: "rg-shared", Subscription: prod, Network: "Disabled", IsolationMode: "AllowOnlyApprovedOutbound"}},
			"Synapse workspaces":          {{Name: "syn-civic-analytics", Group: "rg-data", Subscription: prod, Network: "Disabled", EntraOnly: yes(true), ManagedVNet: "default", PreventExfil: yes(true)}},
			"SignalR services":            {{Name: "sigr-civic-live", Group: "rg-shared", Subscription: prod, DisableLocalAuth: yes(true), Network: "Disabled"}},
			"Web PubSub services":         {{Name: "wps-civic-notify", Group: "rg-shared", Subscription: prod, DisableLocalAuth: yes(true), Network: "Disabled"}},
			"Relay namespaces":            {{Name: "relay-civic-hybrid", Group: "rg-shared", Subscription: prod, Network: "Disabled"}},
			"Communication Services":      {{Name: "acs-civic-notify", Group: "rg-shared", Subscription: prod, DisableLocalAuth: yes(true)}},
			"Azure Maps accounts":         {{Name: "maps-civic-geo", Group: "rg-data", Subscription: prod, DisableLocalAuth: yes(true)}},
			"Batch accounts":              {{Name: "batchcivicjobs", Group: "rg-shared", Subscription: prod, Network: "Disabled", AuthModes: []string{"AAD"}}},
			"Log Analytics workspaces":    {{Name: "law-civic-prod", Group: "rg-ops", Subscription: prod, RetentionDays: intPtr(180), DisableLocalAuth: yes(true)}},
			"Application Insights":        {{Name: "appi-civic-portal", Group: "rg-ops", Subscription: prod, DisableLocalAuth: yes(true), QueryNetwork: "Disabled"}},
			"Managed Grafana":             {{Name: "amg-civic-obs", Group: "rg-ops", Subscription: prod, Network: "Disabled", APIKey: "Disabled"}},
			"IoT hubs":                    {{Name: "iothub-civic-sensors", Group: "rg-iot", Subscription: prod, DisableLocalAuth: yes(true), TLS: "1.2", Network: "Disabled"}},
			"Databricks workspaces":       {{Name: "dbw-civic-ml", Group: "rg-data", Subscription: prod, NoPublicIP: yes(true), Network: "Disabled"}},
			"Data Explorer clusters":      {{Name: "kusto-civic-telemetry", Group: "rg-data", Subscription: prod, DiskEncryption: yes(true), Network: "Disabled", RestrictOutbound: "Enabled"}},
			"Purview accounts":            {{Name: "pview-civic-gov", Group: "rg-data", Subscription: prod, Network: "Disabled", ManagedNetwork: "Disabled"}},
			"role assignments": {
				{Role: ownerRole, Scope: "/subscriptions/" + prod, Who: "1", Kind: "User"}, {Role: ownerRole, Scope: "/subscriptions/" + prod, Who: "2", Kind: "User"},
				{Role: ownerRole, Scope: "/subscriptions/" + prod, Who: "3", Kind: "Group"}, {Role: ownerRole, Scope: "/subscriptions/" + prod, Who: "4", Kind: "User"},
				{Role: ownerRole, Scope: "/subscriptions/" + dev, Who: "1", Kind: "User"}, {Role: ownerRole, Scope: "/subscriptions/" + dev, Who: "5", Kind: "ServicePrincipal"},
			},
			"Defender plans": {
				{Subscription: prod, Name: "StorageAccounts", Tier: "Standard"}, {Subscription: prod, Name: "KeyVaults", Tier: "Standard"}, {Subscription: prod, Name: "SqlServers", Tier: "Free"},
				{Subscription: prod, Name: "OpenSourceRelationalDatabases", Tier: "Standard"}, {Subscription: prod, Name: "CosmosDbs", Tier: "Standard"},
				{Subscription: prod, Name: "AppServices", Tier: "Free"}, {Subscription: prod, Name: "Api", Tier: "Standard"}, {Subscription: prod, Name: "Containers", Tier: "Standard"}, {Subscription: prod, Name: "VirtualMachines", Tier: "Standard"}, {Subscription: prod, Name: "Arm", Tier: "Standard"}, {Subscription: prod, Name: "CloudPosture", Tier: "Standard"},
				{Subscription: dev, Name: "StorageAccounts", Tier: "Free"}, {Subscription: dev, Name: "KeyVaults", Tier: "Free"}, {Subscription: dev, Name: "AppServices", Tier: "Free"}, {Subscription: dev, Name: "Arm", Tier: "Standard"}, {Subscription: dev, Name: "CloudPosture", Tier: "Standard"},
			},
			"Defender security contacts": {
				{Subscription: prod, Name: "default", ContactEnabled: yes(true), ContactEmails: "secops@southerncross.gov.au", NotifySources: &[]azureNotifySource{{SourceType: "Alert", MinimalSeverity: "High"}}},
				{Subscription: dev, Name: "default", ContactEnabled: yes(true), ContactEmails: "secops@southerncross.gov.au", NotifySources: &[]azureNotifySource{{SourceType: "Alert", MinimalSeverity: "High"}}},
			},
			"Defender settings": {
				{Subscription: prod, Name: "WDATP", Enabled: yes(true)},
				{Subscription: prod, Name: "MCAS", Enabled: yes(true)},
				{Subscription: dev, Name: "WDATP", Enabled: yes(true)},
				{Subscription: dev, Name: "MCAS", Enabled: yes(true)},
			},
			"Activity log alerts": {
				{
					Name: "ala-critical-changes-prod", Group: "rg-ops", Subscription: prod, Enabled: yes(true),
					Scopes:       []string{"/subscriptions/" + prod},
					ActionGroups: []azureActionGroup{{ActionGroupID: "/subscriptions/" + prod + "/resourceGroups/rg-ops/providers/microsoft.insights/actionGroups/ag-secops"}},
					AlertCondition: &azureAlertCondition{AllOf: []azureAlertLeaf{
						{Field: "category", Equals: "Administrative"},
						{AnyOf: []azureAlertLeaf{
							{Field: "operationName", Equals: "Microsoft.Authorization/policyAssignments/write"},
							{Field: "operationName", Equals: "Microsoft.Network/networkSecurityGroups/write"},
							{Field: "operationName", Equals: "Microsoft.Security/securitySolutions/write"},
							{Field: "operationName", Equals: "Microsoft.Sql/servers/firewallRules/write"},
						}},
					}},
				},
				{
					Name: "ala-critical-changes-dev", Group: "rg-ops", Subscription: dev, Enabled: yes(true),
					Scopes:       []string{"/subscriptions/" + dev},
					ActionGroups: []azureActionGroup{{ActionGroupID: "/subscriptions/" + dev + "/resourceGroups/rg-ops/providers/microsoft.insights/actionGroups/ag-secops"}},
					AlertCondition: &azureAlertCondition{AllOf: []azureAlertLeaf{
						{Field: "category", Equals: "Administrative"},
						{AnyOf: []azureAlertLeaf{
							{Field: "operationName", Equals: "Microsoft.Authorization/policyAssignments/write"},
							{Field: "operationName", Equals: "Microsoft.Network/networkSecurityGroups/write"},
							{Field: "operationName", Equals: "Microsoft.Security/securitySolutions/write"},
							{Field: "operationName", Equals: "Microsoft.Sql/servers/firewallRules/write"},
						}},
					}},
				},
			},
			"recommendations": {
				{Title: "Machines should have vulnerability findings resolved", Severity: "high", Resources: 2},
				{Title: "Guest accounts with owner permissions on Azure resources should be removed", Severity: "high", Resources: 1},
				{Title: "Diagnostic logs in Key Vault should be enabled", Severity: "low", Resources: 2},
			},
		},
	}
	return &Snapshot{Service: Azure, Mode: "sample", SyncedAt: now.UTC(), Scope: []string{"Development", "Production"}, Findings: d.findings(), Advice: d.advice()}
}

// sampleAtlassian is the Jira and Confluence of the sample organisation.
func sampleAtlassian(now time.Time) *Snapshot {
	const nothing = "Numbat asked without signing in, and got nothing."
	may := func(c Check) Finding {
		return Finding{Check: c, Status: Pass, Found: "Jira says that strangers may not.", Wrong: []Resource{}, Unsure: []Resource{}}
	}
	return &Snapshot{Service: Atlassian, Mode: "sample", SyncedAt: now.UTC(), Scope: []string{"southerncross.atlassian.example"}, Advice: []Advice{}, Findings: []Finding{
		exposed(jiraProjects, nil, nil, 0, nothing),
		exposed(jiraFilters, nil, []Resource{{ID: "10021", Name: "Open incidents, all teams", Note: "It belongs to Liam Callaghan"}}, 1, nothing),
		exposed(jiraDashboards, nil, nil, 0, nothing),
		may(jiraPeople), may(jiraWrite),
		exposed(confluenceSpaces, nil, []Resource{{ID: "98311", Name: "IT operations runbooks", Where: "ITOPS"}, {ID: "98440", Name: "Grants program", Where: "GRANTS"}}, 2, nothing),
	}}
}

// sampleDevOps is the Azure DevOps of the sample organisation. The same checks judge it.
func sampleDevOps(now time.Time) *Snapshot {
	on, off := yes(true), yes(false)
	link := func(name, kind, scheme string, open *bool) devopsConnection {
		c := devopsConnection{project: "Citizen portal", open: open, checksRead: true, guarded: true, Name: name, Type: kind}
		c.Authorization.Scheme = scheme
		return c
	}
	d := &devopsData{
		projects: []devopsProject{{Name: "Citizen portal", Visibility: "private"}, {Name: "Records", Visibility: "private"}, {Name: "Open data", Visibility: "public"}},
		settings: []devopsSettings{
			{project: "Citizen portal", JobScope: on, ReleaseScope: on, RepoScope: on, SettableVars: on, CleanArguments: off, Forks: off, NoForkSecrets: on, BadgesPrivate: on, DisableClassicBuild: on, DisableClassicRelease: on},
			{project: "Records", JobScope: on, ReleaseScope: on, RepoScope: on, SettableVars: on, CleanArguments: on, Forks: off, NoForkSecrets: on, BadgesPrivate: on, DisableClassicBuild: on, DisableClassicRelease: on},
			{project: "Open data", JobScope: on, ReleaseScope: on, RepoScope: on, SettableVars: on, CleanArguments: on, Forks: on, NoForkSecrets: on, ForkLimits: on, CommentForPR: off, CommentForNonTeam: on, CommentForNonContrib: off, BadgesPrivate: on, DisableClassicBuild: on, DisableClassicRelease: on},
		},
		connections:  []devopsConnection{link("Production subscription", "azurerm", "ServicePrincipal", on), link("Development subscription", "azurerm", "WorkloadIdentityFederation", off), link("Container registry", "dockerregistry", "UsernamePassword", off)},
		variables:    []devopsVariables{{project: "Records", ID: 4, Name: "records-release", open: off, checksRead: true, guarded: true}},
		environments: []devopsEnvironment{{project: "Citizen portal", ID: 1, Name: "Production", open: off, checksRead: true, guarded: true}},
		queues:       []devopsQueue{{project: "Citizen portal", ID: 9, Name: "Internal network agents", open: off, checksRead: true, guarded: true}},
		secureFiles:  []devopsSecureFile{{project: "Citizen portal", ID: "sf-1", Name: "code-signing-cert.pfx", open: off, checksRead: true, guarded: true}},
		repositories: []devopsRepository{
			{project: "Citizen portal", Name: "portal", Default: "refs/heads/main", reviewed: true, separate: true, resetVotes: on, commentsResolved: true, buildValidated: true}, {project: "Citizen portal", Name: "infrastructure", Default: "refs/heads/main", buildValidated: true},
			{project: "Records", Name: "records-api", Default: "refs/heads/main", reviewed: true, separate: true, resetVotes: on, commentsResolved: true, buildValidated: true}, {project: "Open data", Name: "datasets", Default: "refs/heads/main", reviewed: true, resetVotes: off, commentsResolved: true, buildValidated: true},
		},
	}
	return &Snapshot{Service: DevOps, Mode: "sample", SyncedAt: now.UTC(), Scope: []string{"southerncross"}, Findings: d.findings(), Advice: []Advice{}}
}
