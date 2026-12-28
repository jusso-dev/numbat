package cloud

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

// azureArea is one query to Azure Resource Graph, which answers for every subscription that the app may read.
// https://learn.microsoft.com/azure/governance/resource-graph/reference/supported-tables-resources
type azureArea struct{ name, query string }

const thisResource = "id, name, group = resourceGroup, subscription = subscriptionId"

var azureAreas = []azureArea{
	{"storage accounts", "resources | where type =~ 'microsoft.storage/storageaccounts' | project " + thisResource +
		", public = properties.allowBlobPublicAccess, https = properties.supportsHttpsTrafficOnly, keys = properties.allowSharedKeyAccess, crossTenant = properties.allowCrossTenantReplication, oauthDefault = properties.defaultToOAuthAuthentication, allowedCopyScope = tostring(properties.allowedCopyScope), hnsEnabled = properties.isHnsEnabled, sftpEnabled = properties.isSftpEnabled, localUserEnabled = properties.isLocalUserEnabled, sasPeriod = tostring(properties.sasPolicy.sasExpirationPeriod), sasAction = tostring(properties.sasPolicy.expirationAction), keyExpirationDays = toint(properties.keyPolicy.keyExpirationPeriodInDays), infraEncryption = properties.encryption.requireInfrastructureEncryption, tls = tostring(properties.minimumTlsVersion), network = tostring(properties.publicNetworkAccess), fallback = tostring(properties.networkAcls.defaultAction)"},
	{"virtual machines", "resources | where type =~ 'microsoft.compute/virtualmachines' | project " + thisResource +
		", hostEncryption = properties.securityProfile.encryptionAtHost, securityType = tostring(properties.securityProfile.securityType), secureBoot = properties.securityProfile.uefiSettings.secureBootEnabled, vTpm = properties.securityProfile.uefiSettings.vTpmEnabled, osType = tostring(properties.storageProfile.osDisk.osType), hasLinuxConfig = isnotnull(properties.osProfile.linuxConfiguration), disablePasswordAuth = properties.osProfile.linuxConfiguration.disablePasswordAuthentication, linuxPatchMode = tostring(properties.osProfile.linuxConfiguration.patchSettings.patchMode), osManagedDisk = tostring(properties.storageProfile.osDisk.managedDisk.id), osDiskVhd = tostring(properties.storageProfile.osDisk.vhd.uri), hasWindowsConfig = isnotnull(properties.osProfile.windowsConfiguration), winPatchMode = tostring(properties.osProfile.windowsConfiguration.patchSettings.patchMode), winAutoUpdates = properties.osProfile.windowsConfiguration.enableAutomaticUpdates"},
	{"virtual machine scale sets", "resources | where type =~ 'microsoft.compute/virtualmachinescalesets' | project " + thisResource +
		", hostEncryption = properties.virtualMachineProfile.securityProfile.encryptionAtHost, securityType = tostring(properties.virtualMachineProfile.securityProfile.securityType), secureBoot = properties.virtualMachineProfile.securityProfile.uefiSettings.secureBootEnabled, vTpm = properties.virtualMachineProfile.securityProfile.uefiSettings.vTpmEnabled, osType = tostring(properties.virtualMachineProfile.storageProfile.osDisk.osType), hasLinuxConfig = isnotnull(properties.virtualMachineProfile.osProfile.linuxConfiguration), disablePasswordAuth = properties.virtualMachineProfile.osProfile.linuxConfiguration.disablePasswordAuthentication, autoOSUpgrade = properties.upgradePolicy.automaticOSUpgradePolicy.enableAutomaticOSUpgrade"},
	{"managed disks", "resources | where type =~ 'microsoft.compute/disks' | project " + thisResource + ", netPolicy = tostring(properties.networkAccessPolicy), dataAccessAuthMode = tostring(properties.dataAccessAuthMode)"},
	{"disk snapshots", "resources | where type =~ 'microsoft.compute/snapshots' | project " + thisResource + ", netPolicy = tostring(properties.networkAccessPolicy), dataAccessAuthMode = tostring(properties.dataAccessAuthMode)"},
	{"network security groups", "resources | where type =~ 'microsoft.network/networksecuritygroups' | project " + thisResource +
		", rules = properties.securityRules, used = coalesce(array_length(properties.networkInterfaces), 0) + coalesce(array_length(properties.subnets), 0) > 0"},
	{"network interfaces", "resources | where type =~ 'microsoft.network/networkinterfaces' | project " + thisResource +
		", nsg = tostring(properties.networkSecurityGroup.id), ipConfigs = properties.ipConfigurations"},
	{"virtual networks", "resources | where type =~ 'microsoft.network/virtualnetworks' | project " + thisResource +
		", subnets = properties.subnets, hasSubnets = isnotnull(properties.subnets)"},
	{"application gateways", "resources | where type =~ 'microsoft.network/applicationgateways' | project " + thisResource +
		", skuTier = tostring(properties.sku.tier), wafEnabled = properties.webApplicationFirewallConfiguration.enabled, wafMode = tostring(properties.webApplicationFirewallConfiguration.firewallMode), wafPolicy = tostring(properties.firewallPolicy.id), sslPolicyType = tostring(properties.sslPolicy.policyType), sslPolicyName = tostring(properties.sslPolicy.policyName), sslMinProtocol = tostring(properties.sslPolicy.minProtocolVersion)"},
	{"WAF policies", "resources | where type =~ 'microsoft.network/applicationgatewaywebapplicationfirewallpolicies' | project " + thisResource +
		", wafState = tostring(properties.policySettings.state), wafMode = tostring(properties.policySettings.mode)"},
	{"Front Door WAF policies", "resources | where type =~ 'microsoft.network/frontdoorwebapplicationfirewallpolicies' | project " + thisResource +
		", wafState = tostring(properties.policySettings.enabledState), wafMode = tostring(properties.policySettings.mode)"},
	{"Azure Firewalls", "resources | where type in~ ('microsoft.network/azurefirewalls', 'microsoft.network/firewallpolicies') | project " + thisResource +
		", threatIntelMode = tostring(properties.threatIntelMode)"},
	{"Bastion hosts", "resources | where type =~ 'microsoft.network/bastionhosts' | project " + thisResource +
		", shareableLink = properties.enableShareableLink"},
	{"API Management services", "resources | where type =~ 'microsoft.apimanagement/service' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess), customProps = properties.customProperties"},
	{"key vaults", "resources | where type =~ 'microsoft.keyvault/vaults' | project " + thisResource +
		", purge = properties.enablePurgeProtection, softDelete = properties.enableSoftDelete, softDeleteRetention = toint(properties.softDeleteRetentionInDays), rbac = properties.enableRbacAuthorization, network = tostring(properties.publicNetworkAccess), fallback = tostring(properties.networkAcls.defaultAction)"},
	{"Managed HSMs", "resources | where type =~ 'microsoft.keyvault/managedhsms' | project " + thisResource +
		", purge = properties.enablePurgeProtection, network = tostring(properties.publicNetworkAccess), fallback = tostring(properties.networkAcls.defaultAction)"},
	{"Recovery Services vaults", "resources | where type =~ 'microsoft.recoveryservices/vaults' | project " + thisResource +
		", softDeleteState = tostring(properties.securitySettings.softDeleteSettings.softDeleteState), immutabilityState = tostring(properties.securitySettings.immutabilitySettings.state)"},
	{"Backup vaults", "resources | where type =~ 'microsoft.dataprotection/backupvaults' | project " + thisResource +
		", softDeleteState = tostring(properties.securitySettings.softDeleteSettings.state), immutabilityState = tostring(properties.securitySettings.immutabilitySettings.state)"},
	{"SQL servers", "resources | where type =~ 'microsoft.sql/servers' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess), entra = properties.administrators.azureADOnlyAuthentication, tls = tostring(properties.minimalTlsVersion), restrictOutbound = tostring(properties.restrictOutboundNetworkAccess)"},
	{"SQL firewall rules", "resources | where type =~ 'microsoft.sql/servers/firewallrules' | project " + thisResource +
		", startIp = tostring(properties.startIpAddress), endIp = tostring(properties.endIpAddress)"},
	{"SQL databases", "resources | where type =~ 'microsoft.sql/servers/databases' and tolower(name) != 'master' | project " + thisResource +
		", backupRedundancy = tostring(properties.currentBackupStorageRedundancy)"},
	{"SQL Managed Instances", "resources | where type =~ 'microsoft.sql/managedinstances' | project " + thisResource +
		", publicDataEndpoint = properties.publicDataEndpointEnabled, entra = properties.administrators.azureADOnlyAuthentication, tls = tostring(properties.minimalTlsVersion)"},
	{"PostgreSQL and MySQL servers", "resources | where type in~ ('microsoft.dbforpostgresql/flexibleservers', 'microsoft.dbformysql/flexibleservers') | project " + thisResource +
		", resourceType = tolower(type), network = tostring(properties.network.publicNetworkAccess), pgEntraAuth = tostring(properties.authConfig.activeDirectoryAuth), pgPasswordAuth = tostring(properties.authConfig.passwordAuth), backupRetentionDays = toint(properties.backup.backupRetentionDays), geoRedundantBackup = tostring(properties.backup.geoRedundantBackup)"},
	{"PostgreSQL and MySQL firewall rules", "resources | where type in~ ('microsoft.dbforpostgresql/flexibleservers/firewallrules', 'microsoft.dbformysql/flexibleservers/firewallrules') | project " + thisResource +
		", startIp = tostring(properties.startIpAddress), endIp = tostring(properties.endIpAddress)"},
	{"Container Instances", "resources | where type =~ 'microsoft.containerinstance/containergroups' | project " + thisResource +
		", ipAddressType = tostring(properties.ipAddress.type), hasIPAddress = isnotnull(properties.ipAddress)"},
	{"Cosmos DB accounts", "resources | where type =~ 'microsoft.documentdb/databaseaccounts' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess), disableLocalAuth = properties.disableLocalAuth, tls = tostring(properties.minimalTlsVersion), disableMetaWrite = properties.disableKeyBasedMetadataWriteAccess, backupPolicyType = tostring(properties.backupPolicy.type)"},
	{"Redis caches", "resources | where type =~ 'microsoft.cache/redis' | project " + thisResource +
		", nonSSL = properties.enableNonSslPort, tls = tostring(properties.minimumTlsVersion), network = tostring(properties.publicNetworkAccess), disableLocalAuth = properties.disableAccessKeyAuthentication"},
	{"Redis Enterprise clusters", "resources | where type =~ 'microsoft.cache/redisenterprise' | project " + thisResource +
		", tls = tostring(properties.minimumTlsVersion), network = tostring(properties.publicNetworkAccess)"},
	{"Virtual Desktop host pools", "resources | where type =~ 'microsoft.desktopvirtualization/hostpools' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess)"},
	{"Virtual Desktop workspaces", "resources | where type =~ 'microsoft.desktopvirtualization/workspaces' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess)"},
	{"Service Bus and Event Hubs", "resources | where type in~ ('microsoft.servicebus/namespaces', 'microsoft.eventhub/namespaces') | project " + thisResource +
		", disableLocalAuth = properties.disableLocalAuth, tls = tostring(properties.minimumTlsVersion), network = tostring(properties.publicNetworkAccess)"},
	{"Event Grid", "resources | where type in~ ('microsoft.eventgrid/topics', 'microsoft.eventgrid/domains') | project " + thisResource +
		", disableLocalAuth = properties.disableLocalAuth, network = tostring(properties.publicNetworkAccess)"},
	{"Event Grid namespaces", "resources | where type =~ 'microsoft.eventgrid/namespaces' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess)"},
	{"container registries", "resources | where type =~ 'microsoft.containerregistry/registries' | project " + thisResource +
		", anonymous = properties.anonymousPullEnabled, admin = properties.adminUserEnabled, network = tostring(properties.publicNetworkAccess), exportPolicy = tostring(properties.policies.exportPolicy.status), softDeletePolicy = tostring(properties.policies.softDeletePolicy.status)"},
	{"AKS clusters", "resources | where type =~ 'microsoft.containerservice/managedclusters' | project " + thisResource +
		", rbac = properties.enableRBAC, disableLocalAuth = properties.disableLocalAccounts, privateCluster = properties.apiServerAccessProfile.enablePrivateCluster, authRanges = properties.apiServerAccessProfile.authorizedIPRanges, disableRunCommand = properties.apiServerAccessProfile.disableRunCommand, agentPools = properties.agentPoolProfiles, hasAgentPools = isnotnull(properties.agentPoolProfiles), netPolicy = tostring(properties.networkProfile.networkPolicy), azurePolicy = properties.addonProfiles.azurepolicy.enabled, httpRouting = properties.addonProfiles.httpApplicationRouting.enabled, hasAddonProfiles = isnotnull(properties.addonProfiles), aadManaged = properties.aadProfile.managed, azureRBAC = properties.aadProfile.enableAzureRBAC, upgradeChannel = tostring(properties.autoUpgradeProfile.upgradeChannel), nodeOSUpgrade = tostring(properties.autoUpgradeProfile.nodeOSUpgradeChannel), imageCleaner = properties.securityProfile.imageCleaner.enabled, oidcEnabled = properties.oidcIssuerProfile.enabled, workloadIdentity = properties.securityProfile.workloadIdentity.enabled, defenderSensor = properties.securityProfile.defender.securityMonitoring.enabled"},
	{"Container Apps", "resources | where type =~ 'microsoft.app/containerapps' | project " + thisResource +
		", hasIngress = isnotnull(properties.configuration.ingress), allowInsecure = properties.configuration.ingress.allowInsecure"},
	{"Container Apps environments", "resources | where type =~ 'microsoft.app/managedenvironments' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess)"},
	{"web apps", "resources | where type =~ 'microsoft.web/sites' | project " + thisResource +
		", https = properties.httpsOnly, tls = tostring(properties.siteConfig.minTlsVersion), scmTls = tostring(properties.siteConfig.scmMinTlsVersion), ftps = tostring(properties.siteConfig.ftpsState), remoteDebug = properties.siteConfig.remoteDebuggingEnabled, hasSiteConfig = isnotnull(properties.siteConfig), corsOrigins = properties.siteConfig.cors.allowedOrigins, corsCreds = properties.siteConfig.cors.supportCredentials"},
	{"web app basic auth", "resources | where type =~ 'microsoft.web/sites/basicpublishingcredentialspolicies' | project " + thisResource +
		", allowBasicAuth = properties.allow"},
	{"Static Web Apps", "resources | where type =~ 'microsoft.web/staticsites' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess)"},
	{"Automation accounts", "resources | where type =~ 'microsoft.automation/automationaccounts' | project " + thisResource +
		", disableLocalAuth = properties.disableLocalAuth, publicAccess = properties.publicNetworkAccess"},
	{"Logic Apps", "resources | where type =~ 'microsoft.logic/workflows' | project " + thisResource +
		", workflowState = tostring(properties.state), triggerAccess = properties.accessControl.triggers, workflowTriggers = properties.definition.triggers"},
	{"AI services", "resources | where type =~ 'microsoft.cognitiveservices/accounts' | project " + thisResource +
		", disableLocalAuth = properties.disableLocalAuth, network = tostring(properties.publicNetworkAccess), fallback = tostring(properties.networkAcls.defaultAction), restrictOutboundBool = properties.restrictOutboundNetworkAccess"},
	{"Bot services", "resources | where type =~ 'microsoft.botservice/botservices' | project " + thisResource +
		", disableLocalAuth = properties.disableLocalAuth, network = tostring(properties.publicNetworkAccess)"},
	{"AI Search services", "resources | where type =~ 'microsoft.search/searchservices' | project " + thisResource +
		", disableLocalAuth = properties.disableLocalAuth, network = tostring(properties.publicNetworkAccess)"},
	{"App Configuration stores", "resources | where type =~ 'microsoft.appconfiguration/configurationstores' | project " + thisResource +
		", disableLocalAuth = properties.disableLocalAuth, network = tostring(properties.publicNetworkAccess), purge = properties.enablePurgeProtection"},
	{"Data Factories", "resources | where type =~ 'microsoft.datafactory/factories' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess)"},
	{"Machine Learning workspaces", "resources | where type =~ 'microsoft.machinelearningservices/workspaces' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess), isolationMode = tostring(properties.managedNetwork.isolationMode)"},
	{"Synapse workspaces", "resources | where type =~ 'microsoft.synapse/workspaces' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess), entraOnly = properties.azureADOnlyAuthentication, managedVNet = tostring(properties.managedVirtualNetwork), preventExfil = properties.managedVirtualNetworkSettings.preventDataExfiltration"},
	{"SignalR services", "resources | where type =~ 'microsoft.signalrservice/signalr' | project " + thisResource +
		", disableLocalAuth = properties.disableLocalAuth, network = tostring(properties.publicNetworkAccess)"},
	{"Web PubSub services", "resources | where type =~ 'microsoft.signalrservice/webpubsub' | project " + thisResource +
		", disableLocalAuth = properties.disableLocalAuth, network = tostring(properties.publicNetworkAccess)"},
	{"Relay namespaces", "resources | where type =~ 'microsoft.relay/namespaces' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess)"},
	{"Communication Services", "resources | where type =~ 'microsoft.communication/communicationservices' | project " + thisResource +
		", disableLocalAuth = properties.disableLocalAuth"},
	{"Azure Maps accounts", "resources | where type =~ 'microsoft.maps/accounts' | project " + thisResource +
		", disableLocalAuth = properties.disableLocalAuth"},
	{"Batch accounts", "resources | where type =~ 'microsoft.batch/batchaccounts' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess), authModes = properties.allowedAuthenticationModes"},
	{"Log Analytics workspaces", "resources | where type =~ 'microsoft.operationalinsights/workspaces' | project " + thisResource +
		", retentionDays = toint(properties.retentionInDays), disableLocalAuth = properties.features.disableLocalAuth"},
	{"Application Insights", "resources | where type =~ 'microsoft.insights/components' | project " + thisResource +
		", disableLocalAuth = coalesce(properties.DisableLocalAuth, properties.disableLocalAuth), queryNetwork = tostring(properties.publicNetworkAccessForQuery)"},
	{"Managed Grafana", "resources | where type =~ 'microsoft.dashboard/grafana' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess), apiKey = tostring(properties.apiKey)"},
	{"IoT hubs", "resources | where type =~ 'microsoft.devices/iothubs' | project " + thisResource +
		", disableLocalAuth = properties.disableLocalAuth, tls = tostring(properties.minTlsVersion), network = tostring(properties.publicNetworkAccess)"},
	{"Databricks workspaces", "resources | where type =~ 'microsoft.databricks/workspaces' | project " + thisResource +
		", noPublicIP = properties.parameters.enableNoPublicIp.value, network = tostring(properties.publicNetworkAccess)"},
	{"Data Explorer clusters", "resources | where type =~ 'microsoft.kusto/clusters' | project " + thisResource +
		", diskEncryption = properties.enableDiskEncryption, network = tostring(properties.publicNetworkAccess), restrictOutbound = tostring(properties.restrictOutboundNetworkAccess)"},
	{"Purview accounts", "resources | where type =~ 'microsoft.purview/accounts' | project " + thisResource +
		", network = tostring(properties.publicNetworkAccess), managedNetwork = tostring(properties.managedResourcesPublicNetworkAccess)"},
	{"role assignments", "authorizationresources | where type =~ 'microsoft.authorization/roleassignments' | extend role = tolower(tostring(split(tostring(properties.roleDefinitionId), '/')[-1]))" +
		" | where role in ('" + ownerRole + "', '" + accessAdminRole + "') | project id, name, role, scope = tolower(tostring(properties.scope)), who = tostring(properties.principalId), kind = tostring(properties.principalType)"},
	{"Defender plans", "securityresources | where type =~ 'microsoft.security/pricings' | project id, name, subscription = subscriptionId, tier = tostring(properties.pricingTier)"},
	{"Defender security contacts", "securityresources | where type =~ 'microsoft.security/securitycontacts' | project id, name, subscription = subscriptionId, contactEnabled = properties.isEnabled, contactEmails = tostring(properties.emails), alertState = tostring(properties.alertNotifications.state), alertMinSev = tostring(properties.alertNotifications.minimalSeverity), notifySources = properties.notificationsSources, roleNotifyState = tostring(properties.notificationsByRole.state), notifyRoles = properties.notificationsByRole.roles"},
	{"Defender settings", "securityresources | where type =~ 'microsoft.security/settings' | where name in~ ('WDATP', 'MCAS') | project id, name, subscription = subscriptionId, enabled = properties.enabled"},
	{"Activity log alerts", "resources | where type =~ 'microsoft.insights/activitylogalerts' | project " + thisResource + ", enabled = properties.enabled, scopes = properties.scopes, alertCondition = properties.condition, actionGroups = properties.actions.actionGroups"},
	{"recommendations", "securityresources | where type =~ 'microsoft.security/assessments' and tostring(properties.status.code) =~ 'Unhealthy'" +
		" | summarize resources = dcount(tostring(properties.resourceDetails.Id)) by title = tostring(properties.displayName), severity = tolower(tostring(properties.metadata.severity))"},
}

// These roles have the same ID in every tenant: https://learn.microsoft.com/azure/role-based-access-control/built-in-roles
const (
	ownerRole       = "8e3af657-a8ff-443c-a75c-2fe8c4bcb635"
	accessAdminRole = "18d7d88d-d35e-4fb5-a5c3-7773c20a72d9"
)

// azureRow is a row of any of the queries. A setting that Azure does not return is nil, which is not the same as false.
type azureRow struct {
	ID           string `json:"id"`
	Name         string `json:"name"`
	Group        string `json:"group"`
	Subscription string `json:"subscription"`

	Public               *bool                        `json:"public"`
	HTTPS                *bool                        `json:"https"`
	Keys                 *bool                        `json:"keys"`
	CrossTenant          *bool                        `json:"crossTenant"`
	OAuthDefault         *bool                        `json:"oauthDefault"`
	AllowedCopyScope     string                       `json:"allowedCopyScope"`
	HNSEnabled           *bool                        `json:"hnsEnabled"`
	SFTPEnabled          *bool                        `json:"sftpEnabled"`
	LocalUserEnabled     *bool                        `json:"localUserEnabled"`
	SASPeriod            string                       `json:"sasPeriod"`
	SASAction            string                       `json:"sasAction"`
	KeyExpirationDays    *int                         `json:"keyExpirationDays"`
	InfraEncryption      *bool                        `json:"infraEncryption"`
	RestrictOutbound     string                       `json:"restrictOutbound"`
	RestrictOutboundBool *bool                        `json:"restrictOutboundBool"`
	BackupRetentionDays  *int                         `json:"backupRetentionDays"`
	GeoRedundantBackup   string                       `json:"geoRedundantBackup"`
	BackupRedundancy     string                       `json:"backupRedundancy"`
	ExportPolicy         string                       `json:"exportPolicy"`
	SoftDeletePolicy     string                       `json:"softDeletePolicy"`
	Purge                *bool                        `json:"purge"`
	SoftDelete           *bool                        `json:"softDelete"`
	SoftDeleteRetention  *int                         `json:"softDeleteRetention"`
	RBAC                 *bool                        `json:"rbac"`
	Entra                *bool                        `json:"entra"`
	PublicDataEndpoint   *bool                        `json:"publicDataEndpoint"`
	APIKey               string                       `json:"apiKey"`
	EntraOnly            *bool                        `json:"entraOnly"`
	ManagedVNet          string                       `json:"managedVNet"`
	PreventExfil         *bool                        `json:"preventExfil"`
	AuthModes            []string                     `json:"authModes"`
	RetentionDays        *int                         `json:"retentionDays"`
	NoPublicIP           *bool                        `json:"noPublicIP"`
	DiskEncryption       *bool                        `json:"diskEncryption"`
	DisableLocalAuth     *bool                        `json:"disableLocalAuth"`
	DisableMetaWrite     *bool                        `json:"disableMetaWrite"`
	AzurePolicy          *bool                        `json:"azurePolicy"`
	HTTPRouting          *bool                        `json:"httpRouting"`
	HasAddonProfiles     *bool                        `json:"hasAddonProfiles"`
	DataAccessAuthMode   string                       `json:"dataAccessAuthMode"`
	AADManaged           *bool                        `json:"aadManaged"`
	AzureRBAC            *bool                        `json:"azureRBAC"`
	UpgradeChannel       string                       `json:"upgradeChannel"`
	NodeOSUpgrade        string                       `json:"nodeOSUpgrade"`
	ImageCleaner         *bool                        `json:"imageCleaner"`
	BackupPolicyType     string                       `json:"backupPolicyType"`
	OIDCEnabled          *bool                        `json:"oidcEnabled"`
	WorkloadIdentity     *bool                        `json:"workloadIdentity"`
	DefenderSensor       *bool                        `json:"defenderSensor"`
	DisableRunCommand    *bool                        `json:"disableRunCommand"`
	AgentPools           []azureAKSAgentPool          `json:"agentPools"`
	HasAgentPools        *bool                        `json:"hasAgentPools"`
	WorkflowState        string                       `json:"workflowState"`
	TriggerAccess        *azureLogicTriggerAccess     `json:"triggerAccess"`
	WorkflowTriggers     map[string]azureLogicTrigger `json:"workflowTriggers"`
	Anonymous            *bool                        `json:"anonymous"`
	Admin                *bool                        `json:"admin"`
	HasIngress           *bool                        `json:"hasIngress"`
	AllowInsecure        *bool                        `json:"allowInsecure"`
	AllowBasicAuth       *bool                        `json:"allowBasicAuth"`
	RemoteDebug          *bool                        `json:"remoteDebug"`
	HasSiteConfig        *bool                        `json:"hasSiteConfig"`
	CORSOrigins          []string                     `json:"corsOrigins"`
	CORSCreds            *bool                        `json:"corsCreds"`
	PublicAccess         *bool                        `json:"publicAccess"`
	TLS                  string                       `json:"tls"`
	ScmTLS               string                       `json:"scmTls"`
	FTPS                 string                       `json:"ftps"`
	NetPolicy            string                       `json:"netPolicy"`
	Network              string                       `json:"network"`
	QueryNetwork         string                       `json:"queryNetwork"`
	ManagedNetwork       string                       `json:"managedNetwork"`
	Fallback             string                       `json:"fallback"`
	ResourceType         string                       `json:"resourceType"`
	PGEntraAuth          string                       `json:"pgEntraAuth"`
	PGPasswordAuth       string                       `json:"pgPasswordAuth"`

	HostEncryption      *bool             `json:"hostEncryption"`
	SecurityType        string            `json:"securityType"`
	SecureBoot          *bool             `json:"secureBoot"`
	VTPM                *bool             `json:"vTpm"`
	OSType              string            `json:"osType"`
	HasLinuxConfig      *bool             `json:"hasLinuxConfig"`
	LinuxPatchMode      string            `json:"linuxPatchMode"`
	OSManagedDisk       string            `json:"osManagedDisk"`
	OSDiskVhd           string            `json:"osDiskVhd"`
	ShareableLink       *bool             `json:"shareableLink"`
	DisablePasswordAuth *bool             `json:"disablePasswordAuth"`
	HasWindowsConfig    *bool             `json:"hasWindowsConfig"`
	WinPatchMode        string            `json:"winPatchMode"`
	WinAutoUpdates      *bool             `json:"winAutoUpdates"`
	AutoOSUpgrade       *bool             `json:"autoOSUpgrade"`
	StartIP             string            `json:"startIp"`
	EndIP               string            `json:"endIp"`
	IPAddressType       string            `json:"ipAddressType"`
	HasIPAddress        *bool             `json:"hasIPAddress"`
	SoftDeleteState     string            `json:"softDeleteState"`
	ImmutabilityState   string            `json:"immutabilityState"`
	SKUTier             string            `json:"skuTier"`
	WAFEnabled          *bool             `json:"wafEnabled"`
	WAFState            string            `json:"wafState"`
	WAFMode             string            `json:"wafMode"`
	WAFPolicy           string            `json:"wafPolicy"`
	ThreatIntelMode     string            `json:"threatIntelMode"`
	CustomProps         map[string]string `json:"customProps"`
	SSLPolicyType       string            `json:"sslPolicyType"`
	SSLPolicyName       string            `json:"sslPolicyName"`
	SSLMinProtocol      string            `json:"sslMinProtocol"`
	Used                *bool             `json:"used"`
	Rules               []azureRule       `json:"rules"`
	NSG                 string            `json:"nsg"`
	IPConfigs           *[]azureIPConfig  `json:"ipConfigs"`
	Subnets             []azureSubnet     `json:"subnets"`
	HasSubnets          *bool             `json:"hasSubnets"`
	IsolationMode       string            `json:"isolationMode"`
	NonSSL              *bool             `json:"nonSSL"`
	PrivateCluster      *bool             `json:"privateCluster"`
	AuthRanges          []string          `json:"authRanges"`

	Role            string               `json:"role"`
	Scope           string               `json:"scope"`
	Who             string               `json:"who"`
	Kind            string               `json:"kind"`
	Tier            string               `json:"tier"`
	ContactEnabled  *bool                `json:"contactEnabled"`
	ContactEmails   string               `json:"contactEmails"`
	AlertState      string               `json:"alertState"`
	AlertMinSev     string               `json:"alertMinSev"`
	NotifySources   *[]azureNotifySource `json:"notifySources"`
	RoleNotifyState string               `json:"roleNotifyState"`
	NotifyRoles     []string             `json:"notifyRoles"`
	Enabled         *bool                `json:"enabled"`
	Scopes          []string             `json:"scopes"`
	AlertCondition  *azureAlertCondition `json:"alertCondition"`
	ActionGroups    []azureActionGroup   `json:"actionGroups"`

	Parents []struct {
		Name string `json:"name"`
	} `json:"parents"`

	Title     string `json:"title"`
	Severity  string `json:"severity"`
	Resources int    `json:"resources"`
}

type azureAKSAgentPool struct {
	Name               string `json:"name"`
	EnableNodePublicIP *bool  `json:"enableNodePublicIP"`
}

type azureIPConfig struct {
	Properties struct {
		Subnet struct {
			ID string `json:"id"`
		} `json:"subnet"`
		PublicIPAddress struct {
			ID string `json:"id"`
		} `json:"publicIPAddress"`
	} `json:"properties"`
}

type azureSubnet struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Properties struct {
		NetworkSecurityGroup struct {
			ID string `json:"id"`
		} `json:"networkSecurityGroup"`
	} `json:"properties"`
}

func subnetLabel(sub azureSubnet) string {
	if n := strings.TrimSpace(sub.Name); n != "" {
		return n
	}
	id := strings.TrimRight(strings.TrimSpace(sub.ID), "/")
	if idx := strings.LastIndex(id, "/"); idx >= 0 && idx+1 < len(id) {
		return id[idx+1:]
	}
	return "unnamed"
}

func isPlatformManagedSubnet(sub azureSubnet) bool {
	switch strings.ToLower(subnetLabel(sub)) {
	case "gatewaysubnet", "azurefirewallsubnet", "azurefirewallmanagementsubnet", "routeserversubnet":
		return true
	default:
		return false
	}
}

type azureLogicTriggerAccess struct {
	AllowedCallerIPAddresses *[]struct {
		AddressRange string `json:"addressRange"`
	} `json:"allowedCallerIpAddresses"`
}

type azureLogicTrigger struct {
	Type string `json:"type"`
	Kind string `json:"kind"`
}

type azureNotifySource struct {
	SourceType      string `json:"sourceType"`
	MinimalSeverity string `json:"minimalSeverity"`
}

type azureAlertCondition struct {
	AllOf []azureAlertLeaf `json:"allOf"`
}

type azureAlertLeaf struct {
	Field       string           `json:"field"`
	Equals      string           `json:"equals"`
	ContainsAny []string         `json:"containsAny"`
	AnyOf       []azureAlertLeaf `json:"anyOf"`
}

type azureActionGroup struct {
	ActionGroupID string `json:"actionGroupId"`
}

type azureRule struct {
	Name       string `json:"name"`
	Properties struct {
		Access    string   `json:"access"`
		Direction string   `json:"direction"`
		Protocol  string   `json:"protocol"`
		Priority  int      `json:"priority"`
		Source    string   `json:"sourceAddressPrefix"`
		Sources   []string `json:"sourceAddressPrefixes"`
		Port      string   `json:"destinationPortRange"`
		Ports     []string `json:"destinationPortRanges"`

		SourcePort   string            `json:"sourcePortRange"`
		SourcePorts  []string          `json:"sourcePortRanges"`
		To           string            `json:"destinationAddressPrefix"`
		ToMany       []string          `json:"destinationAddressPrefixes"`
		SourceGroups []json.RawMessage `json:"sourceApplicationSecurityGroups"`
		ToGroups     []json.RawMessage `json:"destinationApplicationSecurityGroups"`
	} `json:"properties"`
}

// The two kinds of address on the internet. A rule can be for one and not for the other.
const (
	ipv4 = 1 << iota
	ipv6
)

// strangers says for which kinds of address a rule lets everybody in, or nearly. That is also so for a range that is larger
// than any one network, and for everything in Azure, where anybody can rent a computer.
func (r *azureRule) strangers() int {
	kinds := 0
	for _, s := range append([]string{r.Properties.Source}, r.Properties.Sources...) {
		s = strings.ToLower(s)
		if s == "azurecloud" || strings.HasPrefix(s, "azurecloud.") {
			kinds |= ipv4 | ipv6
		}
		if net, err := netip.ParsePrefix(s); err == nil && net.Addr().Is4() && net.Bits() < 8 {
			kinds |= ipv4
		} else if err == nil && net.Addr().Is6() && net.Bits() < 16 {
			kinds |= ipv6
		}
	}
	return kinds | r.everybody()
}

// everybody says for which kinds of address a rule is for all of the internet.
func (r *azureRule) everybody() int {
	kinds := 0
	for _, s := range append([]string{r.Properties.Source}, r.Properties.Sources...) {
		switch strings.ToLower(s) {
		case "*", "internet", "any":
			kinds |= ipv4 | ipv6
		case "0.0.0.0/0":
			kinds |= ipv4
		case "::/0":
			kinds |= ipv6
		}
	}
	return kinds
}

// always reports whether a rule holds for whatever the group protects, and not only for some of it.
func (r *azureRule) always() bool {
	p := &r.Properties
	any := func(one string, many []string) bool {
		return one == "*" || slices.Contains(many, "*") || one == "" && len(many) == 0
	}
	return any(p.To, p.ToMany) && any(p.SourcePort, p.SourcePorts) && len(p.SourceGroups) == 0 && len(p.ToGroups) == 0
}

func (r *azureRule) covers(port int) bool {
	if p := r.Properties.Protocol; p != "*" && !strings.EqualFold(p, "tcp") {
		return false
	}
	return slices.ContainsFunc(append([]string{r.Properties.Port}, r.Properties.Ports...), func(s string) bool {
		if s == "*" {
			return true
		}
		low, high, ranged := strings.Cut(s, "-")
		from, err := strconv.Atoi(strings.TrimSpace(low))
		if err != nil {
			return false
		}
		if !ranged {
			return from == port
		}
		to, err := strconv.Atoi(strings.TrimSpace(high))
		return err == nil && from <= port && port <= to
	})
}

// open lists which of these ports a group lets the internet reach. Azure uses the first rule that fits, in order of priority,
// and blocks what comes from outside if none does. A rule that blocks only counts here if it does so for everybody, and for
// everything behind the group.
func open(rules []azureRule, ports map[int]string) []string {
	inbound := slices.DeleteFunc(slices.Clone(rules), func(r azureRule) bool { return !strings.EqualFold(r.Properties.Direction, "Inbound") })
	slices.SortStableFunc(inbound, func(a, b azureRule) int { return cmp.Compare(a.Properties.Priority, b.Properties.Priority) })
	var out []string
	for _, port := range slices.Sorted(maps.Keys(ports)) {
		blocked := 0
		for i := range inbound {
			r := &inbound[i]
			if !r.covers(port) {
				continue
			}
			if !strings.EqualFold(r.Properties.Access, "Allow") {
				if r.always() {
					blocked |= r.everybody()
				}
			} else if r.strangers()&^blocked != 0 {
				out = append(out, fmt.Sprintf("%s (%d), by the rule %s", ports[port], port, r.Name))
				break
			}
		}
	}
	return out
}

var (
	remotePorts = map[int]string{22: "SSH", 3389: "Remote Desktop", 5985: "WinRM", 5986: "WinRM"}
	dataPorts   = map[int]string{445: "file sharing", 1433: "SQL Server", 3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 9200: "Elasticsearch", 27017: "MongoDB"}

	// planFor says which Defender plan watches each kind of resource. The names are the ones that Azure uses.
	planFor = []struct {
		plan, says string
		areas      []string
	}{
		{"StorageAccounts", "storage", []string{"storage accounts"}},
		{"KeyVaults", "key vaults", []string{"key vaults"}},
		{"SqlServers", "SQL databases", []string{"SQL servers"}},
		{"OpenSourceRelationalDatabases", "PostgreSQL and MySQL", []string{"PostgreSQL and MySQL servers"}},
		{"CosmosDbs", "Cosmos DB", []string{"Cosmos DB accounts"}},
		{"AppServices", "web apps", []string{"web apps"}},
		{"Api", "API Management", []string{"API Management services"}},
		{"Containers", "containers", []string{"container registries", "AKS clusters"}},
		{"VirtualMachines", "servers", []string{"virtual machines", "virtual machine scale sets"}},
	}
)

// azureData is what the queries found, and which of them did not work.
type azureData struct {
	subscriptions map[string]string   // names by ID
	parents       map[string][]string // the management groups above each one, if Azure says
	rows          map[string][]azureRow
	failed        map[string]error
}

func (d *azureData) at(r azureRow, note string) Resource {
	where := cmp.Or(d.subscriptions[r.Subscription], r.Subscription)
	if r.Group != "" {
		where += ", " + r.Group
	}
	return Resource{ID: r.ID, Name: r.Name, Where: where, Note: note}
}

// must is for a setting that has to be on. Without a value it is `missing`, which depends on what Azure does then.
func (d *azureData) must(setting *bool, want bool, missing verdict, r azureRow, note string) (verdict, Resource) {
	if setting == nil {
		if missing == wrong {
			return wrong, d.at(r, note)
		}
		return missing, d.at(r, "")
	}
	if *setting == want {
		return good, Resource{}
	}
	return wrong, d.at(r, note)
}

// oneOf judges a string property strictly. Only values in ok pass, values in bad fail, and anything else is unsure.
func (d *azureData) oneOf(value string, ok, bad []string, r azureRow) (verdict, Resource) {
	v := strings.TrimSpace(value)
	if slices.ContainsFunc(ok, func(s string) bool { return strings.EqualFold(v, s) }) {
		return good, Resource{}
	}
	if slices.ContainsFunc(bad, func(s string) bool { return strings.EqualFold(v, s) }) {
		return wrong, d.at(r, v)
	}
	return unsure, d.at(r, v)
}

// networkOpen is for services with a switch for public access, and a list of networks behind it.
func (d *azureData) networkOpen(r azureRow) (verdict, Resource) {
	if strings.EqualFold(r.Network, "Disabled") || strings.EqualFold(r.Network, "SecuredByPerimeter") || strings.EqualFold(r.Fallback, "Deny") {
		return good, Resource{}
	}
	if r.Network == "" && r.Fallback == "" {
		return unsure, d.at(r, "")
	}
	return wrong, d.at(r, "")
}

// parseAzureSASDays parses an Azure Storage SAS expiration period (<days>.<hh>:<mm>:<ss>).
func parseAzureSASDays(raw string) (float64, bool) {
	dayPart, timePart, ok := strings.Cut(strings.TrimSpace(raw), ".")
	if !ok {
		return 0, false
	}
	days, err := strconv.Atoi(dayPart)
	if err != nil || days < 0 {
		return 0, false
	}
	parts := strings.Split(timePart, ":")
	if len(parts) != 3 {
		return 0, false
	}
	hh, err1 := strconv.Atoi(parts[0])
	mm, err2 := strconv.Atoi(parts[1])
	ss, err3 := strconv.Atoi(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || hh < 0 || hh >= 24 || mm < 0 || mm >= 60 || ss < 0 || ss >= 60 {
		return 0, false
	}
	return float64(days) + float64(hh)/24.0 + float64(mm)/1440.0 + float64(ss)/86400.0, true
}

func (d *azureData) findings() []Finding {
	sqlDisabled := map[string]bool{}
	if d.failed["SQL servers"] == nil {
		for _, s := range d.rows["SQL servers"] {
			if strings.EqualFold(strings.TrimSpace(s.Network), "Disabled") && s.ID != "" {
				sqlDisabled[strings.ToLower(strings.TrimRight(s.ID, "/"))] = true
			}
		}
	}
	activeSQLRules := slices.DeleteFunc(slices.Clone(d.rows["SQL firewall rules"]), func(r azureRow) bool {
		parent := sqlRuleParentServerID(r.ID)
		return parent != "" && sqlDisabled[parent]
	})
	ossDBDisabled := map[string]bool{}
	if d.failed["PostgreSQL and MySQL servers"] == nil {
		for _, s := range d.rows["PostgreSQL and MySQL servers"] {
			if strings.EqualFold(strings.TrimSpace(s.Network), "Disabled") && s.ID != "" {
				ossDBDisabled[strings.ToLower(strings.TrimRight(s.ID, "/"))] = true
			}
		}
	}
	activeOSSDBRules := slices.DeleteFunc(slices.Clone(d.rows["PostgreSQL and MySQL firewall rules"]), func(r azureRow) bool {
		parent := sqlRuleParentServerID(r.ID)
		return parent != "" && ossDBDisabled[parent]
	})
	linuxVMs := slices.DeleteFunc(slices.Clone(d.rows["virtual machines"]), func(r azureRow) bool { return !isLinuxRow(r) })
	linuxVMSS := slices.DeleteFunc(slices.Clone(d.rows["virtual machine scale sets"]), func(r azureRow) bool { return !isLinuxRow(r) })
	windowsVMs := slices.DeleteFunc(slices.Clone(d.rows["virtual machines"]), func(r azureRow) bool { return !isWindowsRow(r) })
	look := func(c Check, one, area string, f func(azureRow) (verdict, Resource)) Finding {
		return judge(c, one, area, d.rows[area], d.failed[area], f)
	}
	storage := func(c Check, f func(azureRow) (verdict, Resource)) Finding {
		return look(c, "storage account", "storage accounts", f)
	}
	groups := func(c Check, ports map[int]string) Finding {
		return look(c, "network security group", "network security groups", func(r azureRow) (verdict, Resource) {
			ways := open(r.Rules, ports)
			if len(ways) == 0 || r.Used != nil && !*r.Used {
				return good, Resource{} // rules that nothing uses open nothing
			}
			return wrong, d.at(r, strings.Join(ways, "; "))
		})
	}
	subnetSeen := map[string]bool{}
	subnetNSG := map[string]bool{}
	for _, vnet := range d.rows["virtual networks"] {
		for _, sub := range vnet.Subnets {
			id := strings.ToLower(strings.TrimSpace(sub.ID))
			if id == "" {
				continue
			}
			subnetSeen[id] = true
			if strings.TrimSpace(sub.Properties.NetworkSecurityGroup.ID) != "" {
				subnetNSG[id] = true
			}
		}
	}
	wafPolicies := map[string]azureRow{}
	for _, p := range d.rows["WAF policies"] {
		if id := strings.ToLower(strings.TrimSpace(p.ID)); id != "" {
			wafPolicies[id] = p
		}
	}
	var pgRows []azureRow
	for _, r := range d.rows["PostgreSQL and MySQL servers"] {
		if strings.EqualFold(r.ResourceType, "microsoft.dbforpostgresql/flexibleservers") {
			pgRows = append(pgRows, r)
		}
	}
	out := []Finding{
		groups(remoteAccess, remotePorts),
		groups(databasePorts, dataPorts),
		look(nicNoNSG, "network interface", "network interfaces", func(r azureRow) (verdict, Resource) {
			if r.IPConfigs == nil {
				return unsure, d.at(r, "IP configurations were not returned")
			}
			var publicSubs []string
			for _, c := range *r.IPConfigs {
				if strings.TrimSpace(c.Properties.PublicIPAddress.ID) != "" {
					publicSubs = append(publicSubs, strings.ToLower(strings.TrimSpace(c.Properties.Subnet.ID)))
				}
			}
			if len(publicSubs) == 0 || strings.TrimSpace(r.NSG) != "" {
				return good, Resource{}
			}
			if d.failed["virtual networks"] != nil {
				return unsure, d.at(r, "Subnets could not be read to check for a network security group")
			}
			unknown := false
			for _, subID := range publicSubs {
				if subID == "" || !subnetSeen[subID] {
					unknown = true
					continue
				}
				if !subnetNSG[subID] {
					return wrong, d.at(r, "Public IP has no network security group on the interface or subnet")
				}
			}
			if unknown {
				return unsure, d.at(r, "Subnet could not be checked for a network security group")
			}
			return good, Resource{}
		}),
		look(subnetNoNSG, "virtual network", "virtual networks", func(r azureRow) (verdict, Resource) {
			if len(r.Subnets) == 0 {
				if r.HasSubnets != nil && *r.HasSubnets {
					return good, Resource{}
				}
				return unsure, d.at(r, "Subnets were not returned")
			}
			var missing []string
			for _, sub := range r.Subnets {
				if isPlatformManagedSubnet(sub) {
					continue
				}
				if strings.TrimSpace(sub.Properties.NetworkSecurityGroup.ID) == "" {
					missing = append(missing, subnetLabel(sub))
				}
			}
			if len(missing) > 0 {
				return wrong, d.at(r, "Subnets without a network security group: "+strings.Join(missing, ", "))
			}
			return good, Resource{}
		}),
		look(appGatewayWAF, "application gateway", "application gateways", func(r azureRow) (verdict, Resource) {
			if policyID := strings.ToLower(strings.TrimSpace(r.WAFPolicy)); policyID != "" {
				if d.failed["WAF policies"] != nil {
					return unsure, d.at(r, "Linked WAF policy could not be read")
				}
				p, ok := wafPolicies[policyID]
				if !ok {
					return unsure, d.at(r, "Linked WAF policy was not returned")
				}
				state := strings.TrimSpace(p.WAFState)
				mode := strings.TrimSpace(p.WAFMode)
				switch {
				case strings.EqualFold(state, "Disabled"):
					return wrong, d.at(r, "Linked WAF policy is disabled")
				case strings.EqualFold(mode, "Detection"):
					return wrong, d.at(r, "Linked WAF policy is in Detection mode")
				case strings.EqualFold(state, "Enabled") && strings.EqualFold(mode, "Prevention"):
					return good, Resource{}
				default:
					return unsure, d.at(r, strings.TrimSpace(state+" "+mode))
				}
			}
			if r.WAFEnabled != nil {
				if !*r.WAFEnabled {
					return wrong, d.at(r, "Web Application Firewall is disabled")
				}
				mode := strings.TrimSpace(r.WAFMode)
				switch {
				case strings.EqualFold(mode, "Prevention"):
					return good, Resource{}
				case strings.EqualFold(mode, "Detection"):
					return wrong, d.at(r, "Web Application Firewall is in Detection mode")
				default:
					return unsure, d.at(r, mode)
				}
			}
			sku := strings.TrimSpace(r.SKUTier)
			if strings.EqualFold(sku, "Standard") || strings.EqualFold(sku, "Standard_v2") {
				return wrong, d.at(r, "SKU tier "+sku+" has no Web Application Firewall")
			}
			return unsure, d.at(r, "")
		}),
		look(appGatewayTLS, "application gateway", "application gateways", func(r azureRow) (verdict, Resource) {
			if strings.TrimSpace(r.SSLMinProtocol) != "" {
				return d.oneOf(r.SSLMinProtocol, []string{"TLSv1_2", "TLSv1_3"}, []string{"TLSv1_0", "TLSv1_1"}, r)
			}
			name := strings.TrimSpace(r.SSLPolicyName)
			switch strings.ToLower(name) {
			case "appgwsslpolicy20220101", "appgwsslpolicy20220101s", "appgwsslpolicy20170401s":
				return good, Resource{}
			case "appgwsslpolicy20150501", "appgwsslpolicy20170401":
				return wrong, d.at(r, name)
			case "":
				return unsure, d.at(r, "SSL policy was not returned")
			default:
				return unsure, d.at(r, "Unrecognised SSL policy "+name)
			}
		}),
		// An older account can allow it and not say so. Microsoft's own script lists those with the open ones.
		storage(storagePublic, func(r azureRow) (verdict, Resource) { return d.must(r.Public, false, unsure, r, "") }),
		storage(storageHTTPS, func(r azureRow) (verdict, Resource) { return d.must(r.HTTPS, true, unsure, r, "") }),
		storage(storageTLS, func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.TLS, []string{"TLS1_2", "TLS1_3"}, []string{"TLS1_0", "TLS1_1"}, r)
		}),
		storage(storageNetwork, d.networkOpen),
		storage(storageKeys, func(r azureRow) (verdict, Resource) { return d.must(r.Keys, false, wrong, r, "") }),
		storage(storageCrossTenant, func(r azureRow) (verdict, Resource) {
			return d.must(r.CrossTenant, false, unsure, r, "Cross-tenant object replication is allowed")
		}),
		storage(storageOAuthDefault, func(r azureRow) (verdict, Resource) {
			return d.must(r.OAuthDefault, true, unsure, r, "Default to Entra ID authorisation is off")
		}),
		storage(storageCopyScope, func(r azureRow) (verdict, Resource) {
			scope := strings.TrimSpace(r.AllowedCopyScope)
			switch {
			case strings.EqualFold(scope, "AAD"), strings.EqualFold(scope, "PrivateLink"):
				return good, Resource{}
			case scope == "":
				return wrong, d.at(r, "Copy operations are allowed from any storage account")
			default:
				return unsure, d.at(r, "Unrecognised allowed copy scope: "+scope)
			}
		}),
		storage(storageSASPolicy, func(r azureRow) (verdict, Resource) {
			if r.Keys != nil && !*r.Keys {
				return good, Resource{}
			}
			period := strings.TrimSpace(r.SASPeriod)
			if period == "" {
				return wrong, d.at(r, "No SAS expiration policy configured")
			}
			days, ok := parseAzureSASDays(period)
			if !ok || days <= 0 {
				return unsure, d.at(r, "Unrecognised SAS expiration period: "+period)
			}
			if days > 7 {
				return wrong, d.at(r, "SAS expiration period exceeds 7 days ("+period+")")
			}
			action := strings.TrimSpace(r.SASAction)
			if strings.EqualFold(action, "Log") || strings.EqualFold(action, "Block") {
				return good, Resource{}
			}
			return unsure, d.at(r, "Unrecognised SAS expiration action: "+action)
		}),
		storage(storageKeyRotation, func(r azureRow) (verdict, Resource) {
			if r.Keys != nil && !*r.Keys {
				return good, Resource{}
			}
			if r.KeyExpirationDays == nil {
				return wrong, d.at(r, "No key rotation reminder configured")
			}
			if *r.KeyExpirationDays <= 0 {
				return unsure, d.at(r, "Unrecognised key expiration period")
			}
			if *r.KeyExpirationDays > 90 {
				return wrong, d.at(r, fmt.Sprintf("Key rotation reminder is %s (maximum 90 days)", count(*r.KeyExpirationDays, "day", "days")))
			}
			return good, Resource{}
		}),
		storage(storageInfraEncryption, func(r azureRow) (verdict, Resource) {
			return d.must(r.InfraEncryption, true, unsure, r, "Infrastructure encryption is off")
		}),
		look(diskPublic, "managed disk", "managed disks", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.NetPolicy, []string{"DenyAll", "AllowPrivate"}, []string{"AllowAll"}, r)
		}),
		look(diskEntraAuth, "managed disk", "managed disks", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.DataAccessAuthMode, []string{"AzureActiveDirectory"}, []string{"None"}, r)
		}),
		look(snapshotPublic, "disk snapshot", "disk snapshots", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.NetPolicy, []string{"DenyAll", "AllowPrivate"}, []string{"AllowAll"}, r)
		}),
		look(snapshotEntraAuth, "disk snapshot", "disk snapshots", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.DataAccessAuthMode, []string{"AzureActiveDirectory"}, []string{"None"}, r)
		}),
		look(vmEncryptionAtHost, "virtual machine", "virtual machines", func(r azureRow) (verdict, Resource) {
			return d.must(r.HostEncryption, true, unsure, r, "Encryption at host is off")
		}),
		look(vmTrustedLaunch, "virtual machine", "virtual machines", d.trustedLaunch),
		look(vmssEncryptionAtHost, "virtual machine scale set", "virtual machine scale sets", func(r azureRow) (verdict, Resource) {
			return d.must(r.HostEncryption, true, unsure, r, "Encryption at host is off")
		}),
		look(vmssTrustedLaunch, "virtual machine scale set", "virtual machine scale sets", d.trustedLaunch),
		look(vaultPurge, "key vault", "key vaults", func(r azureRow) (verdict, Resource) { return d.must(r.Purge, true, wrong, r, "") }),
		look(vaultSoftDelete, "key vault", "key vaults", func(r azureRow) (verdict, Resource) {
			return d.must(r.SoftDelete, true, unsure, r, "Soft delete is off")
		}),
		look(vaultRetention, "key vault", "key vaults", func(r azureRow) (verdict, Resource) {
			if r.SoftDelete != nil && !*r.SoftDelete {
				return wrong, d.at(r, "Soft delete is off")
			}
			if r.SoftDelete == nil {
				return unsure, d.at(r, "Soft delete setting was not returned")
			}
			if r.SoftDeleteRetention == nil || *r.SoftDeleteRetention <= 0 {
				return unsure, d.at(r, "Soft-delete retention days were not returned")
			}
			if *r.SoftDeleteRetention < 90 {
				return wrong, d.at(r, fmt.Sprintf("Soft-delete retention is %s (minimum 90 days)", count(*r.SoftDeleteRetention, "day", "days")))
			}
			return good, Resource{}
		}),
		look(vaultRBAC, "key vault", "key vaults", func(r azureRow) (verdict, Resource) { return d.must(r.RBAC, true, unsure, r, "") }),
		look(vaultNetwork, "key vault", "key vaults", func(r azureRow) (verdict, Resource) {
			if r.Fallback == "" {
				r.Fallback = "Allow" // a vault without a list of networks answers all of them
			}
			return d.networkOpen(r)
		}),
		look(backupSoftDelete, "backup vault", "Recovery Services vaults", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.SoftDeleteState, []string{"Enabled", "AlwaysON"}, []string{"Disabled"}, r)
		}),
		look(backupImmutability, "backup vault", "Recovery Services vaults", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.ImmutabilityState, []string{"Locked", "Unlocked"}, []string{"Disabled"}, r)
		}),
		look(backupVaultSoftDelete, "Backup vault", "Backup vaults", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.SoftDeleteState, []string{"On", "AlwaysOn"}, []string{"Off"}, r)
		}),
		look(backupVaultImmutability, "Backup vault", "Backup vaults", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.ImmutabilityState, []string{"Locked", "Unlocked"}, []string{"Disabled"}, r)
		}),
		look(sqlNetwork, "SQL server", "SQL servers", d.networkOpen),
		look(sqlEntra, "SQL server", "SQL servers", func(r azureRow) (verdict, Resource) { return d.must(r.Entra, true, wrong, r, "") }),
		look(sqlTLS, "SQL server", "SQL servers", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.TLS, []string{"1.2", "1.3"}, []string{"1.0", "1.1", "None"}, r)
		}),
		look(sqlOutbound, "SQL server", "SQL servers", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.RestrictOutbound, []string{"Enabled"}, []string{"Disabled"}, r)
		}),
		look(sqlMINetwork, "SQL Managed Instance", "SQL Managed Instances", func(r azureRow) (verdict, Resource) {
			return d.must(r.PublicDataEndpoint, false, unsure, r, "Public data endpoint is enabled")
		}),
		look(sqlMIEntra, "SQL Managed Instance", "SQL Managed Instances", func(r azureRow) (verdict, Resource) {
			return d.must(r.Entra, true, unsure, r, "SQL password authentication is enabled")
		}),
		look(sqlMITLS, "SQL Managed Instance", "SQL Managed Instances", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.TLS, []string{"1.2", "1.3"}, []string{"1.0", "1.1", "None"}, r)
		}),
		look(ossDBNetwork, "PostgreSQL or MySQL server", "PostgreSQL and MySQL servers", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		judge(pgEntraOnly, "PostgreSQL flexible server", "PostgreSQL and MySQL servers", pgRows, d.failed["PostgreSQL and MySQL servers"], func(r azureRow) (verdict, Resource) {
			entra := strings.TrimSpace(r.PGEntraAuth)
			pwd := strings.TrimSpace(r.PGPasswordAuth)
			switch {
			case strings.EqualFold(pwd, "Enabled"):
				return wrong, d.at(r, "Password authentication is enabled")
			case strings.EqualFold(entra, "Disabled"):
				return wrong, d.at(r, "Microsoft Entra authentication is disabled")
			case strings.EqualFold(entra, "Enabled") && strings.EqualFold(pwd, "Disabled"):
				return good, Resource{}
			default:
				return unsure, d.at(r, strings.TrimSpace(entra+" "+pwd))
			}
		}),
		look(cosmosNetwork, "Cosmos DB account", "Cosmos DB accounts", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled", "SecuredByPerimeter"}, []string{"Enabled"}, r)
		}),
		look(cosmosKeys, "Cosmos DB account", "Cosmos DB accounts", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Account master keys can still be used")
		}),
		look(cosmosTLS, "Cosmos DB account", "Cosmos DB accounts", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.TLS, []string{"Tls12", "Tls13"}, []string{"Tls", "Tls11"}, r)
		}),
		look(cosmosMetadataWrite, "Cosmos DB account", "Cosmos DB accounts", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableMetaWrite, true, unsure, r, "Key-based metadata write access is allowed")
		}),
		look(cosmosContinuousBackup, "Cosmos DB account", "Cosmos DB accounts", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.BackupPolicyType, []string{"Continuous"}, []string{"Periodic"}, r)
		}),
		look(redisSSL, "Redis cache", "Redis caches", func(r azureRow) (verdict, Resource) {
			return d.must(r.NonSSL, false, unsure, r, "Unencrypted port 6379 is open")
		}),
		look(redisTLS, "Redis cache", "Redis caches", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.TLS, []string{"1.2", "1.3"}, []string{"1.0", "1.1"}, r)
		}),
		look(redisNetwork, "Redis cache", "Redis caches", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(redisAuth, "Redis cache", "Redis caches", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Access key authentication is enabled")
		}),
		look(messagingAuth, "messaging namespace", "Service Bus and Event Hubs", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local SAS key authentication is enabled")
		}),
		look(messagingTLS, "messaging namespace", "Service Bus and Event Hubs", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.TLS, []string{"1.2", "1.3"}, []string{"1.0", "1.1"}, r)
		}),
		look(messagingNetwork, "messaging namespace", "Service Bus and Event Hubs", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(eventGridAuth, "Event Grid resource", "Event Grid", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local access key authentication is enabled")
		}),
		look(eventGridNetwork, "Event Grid resource", "Event Grid", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(registryAnonymous, "container registry", "container registries", func(r azureRow) (verdict, Resource) { return d.must(r.Anonymous, false, unsure, r, "") }),
		look(registryAdmin, "container registry", "container registries", func(r azureRow) (verdict, Resource) { return d.must(r.Admin, false, unsure, r, "") }),
		look(registryNetwork, "container registry", "container registries", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(aksRBAC, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			return d.must(r.RBAC, true, unsure, r, "Kubernetes RBAC is off")
		}),
		look(aksLocalAccounts, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local cluster admin accounts are still enabled")
		}),
		look(aksAPIAccess, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			if r.PrivateCluster != nil && *r.PrivateCluster {
				return good, Resource{}
			}
			validRanges := 0
			invalid := false
			for _, raw := range r.AuthRanges {
				s := strings.TrimSpace(raw)
				if s == "" {
					continue
				}
				if s == "0.0.0.0/0" || s == "::/0" {
					return wrong, d.at(r, "Authorized IP ranges allow all internet addresses")
				}
				if p, err := netip.ParsePrefix(s); err == nil {
					if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
						return wrong, d.at(r, "Authorized IP ranges allow broad or all internet addresses")
					}
					validRanges++
					continue
				}
				if _, err := netip.ParseAddr(s); err == nil {
					validRanges++
					continue
				}
				invalid = true
			}
			if invalid {
				return unsure, d.at(r, "Authorized IP ranges contain an unrecognised address")
			}
			if validRanges > 0 {
				return good, Resource{}
			}
			if r.PrivateCluster != nil && !*r.PrivateCluster {
				return wrong, d.at(r, "Public API server has no authorized IP ranges")
			}
			return unsure, d.at(r, "")
		}),
		look(aksNetworkPolicy, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.NetPolicy, []string{"azure", "calico", "cilium"}, []string{"none"}, r)
		}),
		look(aksAzurePolicy, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			return d.must(r.AzurePolicy, true, unsure, r, "Azure Policy add-on is disabled")
		}),
		look(aksAzureRBAC, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			if (r.AADManaged != nil && !*r.AADManaged) || (r.AzureRBAC != nil && !*r.AzureRBAC) {
				return wrong, d.at(r, "Azure RBAC for Kubernetes authorisation is not enabled")
			}
			if r.AADManaged != nil && *r.AADManaged && r.AzureRBAC != nil && *r.AzureRBAC {
				return good, Resource{}
			}
			return unsure, d.at(r, "")
		}),
		look(aksAutoUpgrade, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.UpgradeChannel, []string{"patch", "stable", "rapid", "node-image"}, []string{"none"}, r)
		}),
		look(aksNodeOSUpgrade, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.NodeOSUpgrade, []string{"NodeImage", "SecurityPatch"}, []string{"None", "Unmanaged"}, r)
		}),
		look(aksImageCleaner, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			return d.must(r.ImageCleaner, true, unsure, r, "AKS Image Cleaner is disabled")
		}),
		look(aksWorkloadIdentity, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			if (r.OIDCEnabled != nil && !*r.OIDCEnabled) || (r.WorkloadIdentity != nil && !*r.WorkloadIdentity) {
				return wrong, d.at(r, "OIDC issuer or Entra Workload Identity is disabled")
			}
			if r.OIDCEnabled != nil && *r.OIDCEnabled && r.WorkloadIdentity != nil && *r.WorkloadIdentity {
				return good, Resource{}
			}
			return unsure, d.at(r, "")
		}),
		look(aksDefenderSensor, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			return d.must(r.DefenderSensor, true, unsure, r, "Microsoft Defender threat detection sensor is disabled")
		}),
		look(aksRunCommand, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableRunCommand, true, unsure, r, "AKS Run Command is enabled")
		}),
		look(aksNodePublicIP, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			var exposed []string
			for _, pool := range r.AgentPools {
				if pool.EnableNodePublicIP != nil && *pool.EnableNodePublicIP {
					name := strings.TrimSpace(pool.Name)
					if name == "" {
						name = "unnamed"
					}
					exposed = append(exposed, name)
				}
			}
			if len(exposed) > 0 {
				return wrong, d.at(r, fmt.Sprintf("Node public IPs enabled on %s", strings.Join(exposed, ", ")))
			}
			if r.HasAgentPools == nil || !*r.HasAgentPools || len(r.AgentPools) == 0 {
				return unsure, d.at(r, "Agent pool profiles were not returned")
			}
			return good, Resource{}
		}),
		look(aksHTTPRouting, "AKS cluster", "AKS clusters", func(r azureRow) (verdict, Resource) {
			if r.HTTPRouting != nil && *r.HTTPRouting {
				return wrong, d.at(r, "HTTP application routing add-on is enabled")
			}
			if (r.HTTPRouting != nil && !*r.HTTPRouting) || (r.HasAddonProfiles != nil && *r.HasAddonProfiles) {
				return good, Resource{}
			}
			return unsure, d.at(r, "Add-on profiles were not returned")
		}),
		look(webHTTPS, "web app", "web apps", func(r azureRow) (verdict, Resource) { return d.must(r.HTTPS, true, unsure, r, "") }),
		look(webTLS, "web app", "web apps", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.TLS, []string{"1.2", "1.3"}, []string{"1.0", "1.1"}, r)
		}),
		look(webFTPS, "web app", "web apps", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.FTPS, []string{"Disabled", "FtpsOnly"}, []string{"AllAllowed"}, r)
		}),
		look(webRemoteDebug, "web app", "web apps", func(r azureRow) (verdict, Resource) {
			return d.must(r.RemoteDebug, false, unsure, r, "Remote debugging is turned on")
		}),
		look(webBasicAuth, "web app publishing policy", "web app basic auth", func(r azureRow) (verdict, Resource) {
			at := d.at(r, "")
			at.Name = webBasicAuthResourceName(r)
			if r.AllowBasicAuth == nil {
				return unsure, at
			}
			if *r.AllowBasicAuth {
				at.Note = "Basic publishing credentials are allowed"
				return wrong, at
			}
			return good, Resource{}
		}),
		look(webCORS, "web app", "web apps", func(r azureRow) (verdict, Resource) {
			for _, origin := range r.CORSOrigins {
				if strings.TrimSpace(origin) == "*" {
					note := "Wildcard CORS (*) allowed"
					if r.CORSCreds != nil && *r.CORSCreds {
						note = "Wildcard CORS (*) with credentials allowed"
					}
					return wrong, d.at(r, note)
				}
			}
			if r.HasSiteConfig == nil || !*r.HasSiteConfig {
				return unsure, d.at(r, "Site configuration was not returned")
			}
			return good, Resource{}
		}),
		look(containerAppHTTPS, "container app", "Container Apps", func(r azureRow) (verdict, Resource) {
			if r.HasIngress != nil && !*r.HasIngress {
				return good, Resource{}
			}
			if r.AllowInsecure != nil {
				if *r.AllowInsecure {
					return wrong, d.at(r, "Plain HTTP traffic is allowed on ingress")
				}
				return good, Resource{}
			}
			return unsure, d.at(r, "")
		}),
		look(automationAuth, "Automation account", "Automation accounts", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local authentication is enabled")
		}),
		look(automationNetwork, "Automation account", "Automation accounts", func(r azureRow) (verdict, Resource) {
			return d.must(r.PublicAccess, false, unsure, r, "Public network access is enabled")
		}),
		look(logicAppTriggers, "Logic App", "Logic Apps", func(r azureRow) (verdict, Resource) {
			state := strings.TrimSpace(r.WorkflowState)
			if strings.EqualFold(state, "Disabled") {
				return good, Resource{}
			}
			if state != "" && !strings.EqualFold(state, "Enabled") {
				return unsure, d.at(r, state)
			}
			hasHTTP, triggersKnown := logicAppHasHTTPTrigger(r.WorkflowTriggers)
			if triggersKnown && !hasHTTP {
				return good, Resource{}
			}
			if r.TriggerAccess != nil && r.TriggerAccess.AllowedCallerIPAddresses != nil {
				ranges := *r.TriggerAccess.AllowedCallerIPAddresses
				if len(ranges) == 0 {
					return good, Resource{}
				}
				hasUnknown := false
				for _, entry := range ranges {
					switch classifyLogicIPRange(entry.AddressRange) {
					case wrong:
						return wrong, d.at(r, "Trigger IP restrictions allow all or broad internet addresses")
					case unsure:
						hasUnknown = true
					}
				}
				if hasUnknown {
					return unsure, d.at(r, "Trigger IP restrictions contain an unrecognised address range")
				}
				return good, Resource{}
			}
			if triggersKnown && hasHTTP {
				return wrong, d.at(r, "HTTP trigger accepts requests from any IP address")
			}
			return unsure, d.at(r, "Trigger definition and access control were not returned")
		}),
		look(aiAuth, "AI services account", "AI services", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local API key authentication is enabled")
		}),
		look(aiNetwork, "AI services account", "AI services", d.networkOpen),
		look(aiOutbound, "AI services account", "AI services", func(r azureRow) (verdict, Resource) {
			return d.must(r.RestrictOutboundBool, true, unsure, r, "Outbound network access is unrestricted")
		}),
		look(searchAuth, "AI Search service", "AI Search services", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local API key authentication is enabled")
		}),
		look(searchNetwork, "AI Search service", "AI Search services", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(appConfigAuth, "App Configuration store", "App Configuration stores", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local access key authentication is enabled")
		}),
		look(appConfigNetwork, "App Configuration store", "App Configuration stores", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(appConfigPurge, "App Configuration store", "App Configuration stores", func(r azureRow) (verdict, Resource) {
			return d.must(r.Purge, true, unsure, r, "Purge protection is disabled")
		}),
		look(adfNetwork, "Data Factory", "Data Factories", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(amlNetwork, "Machine Learning workspace", "Machine Learning workspaces", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(amlManagedNet, "Machine Learning workspace", "Machine Learning workspaces", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.IsolationMode, []string{"AllowOnlyApprovedOutbound"}, []string{"Disabled", "AllowInternetOutbound"}, r)
		}),
		look(synapseNetwork, "Synapse workspace", "Synapse workspaces", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(synapseEntra, "Synapse workspace", "Synapse workspaces", func(r azureRow) (verdict, Resource) {
			return d.must(r.EntraOnly, true, unsure, r, "SQL local authentication is enabled")
		}),
		look(synapseExfiltration, "Synapse workspace", "Synapse workspaces", func(r azureRow) (verdict, Resource) {
			if r.PreventExfil == nil {
				return unsure, d.at(r, strings.TrimSpace(r.ManagedVNet))
			}
			if *r.PreventExfil {
				return good, Resource{}
			}
			return wrong, d.at(r, "Managed virtual network data exfiltration protection is disabled")
		}),
		look(signalRAuth, "SignalR service", "SignalR services", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local access key authentication is enabled")
		}),
		look(signalRNetwork, "SignalR service", "SignalR services", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(webPubSubAuth, "Web PubSub service", "Web PubSub services", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local access key authentication is enabled")
		}),
		look(webPubSubNetwork, "Web PubSub service", "Web PubSub services", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(batchAuth, "Batch account", "Batch accounts", func(r azureRow) (verdict, Resource) {
			if len(r.AuthModes) == 0 {
				return unsure, d.at(r, "Allowed authentication modes were not returned")
			}
			recognised := 0
			unknown := false
			for _, raw := range r.AuthModes {
				mode := strings.TrimSpace(raw)
				switch {
				case strings.EqualFold(mode, "SharedKey"):
					return wrong, d.at(r, "SharedKey authentication is allowed")
				case strings.EqualFold(mode, "AAD"), strings.EqualFold(mode, "TaskAuthenticationToken"):
					recognised++
				default:
					unknown = true
				}
			}
			if unknown || recognised == 0 {
				return unsure, d.at(r, "Unrecognised authentication modes were returned")
			}
			return good, d.at(r, "")
		}),
		look(batchNetwork, "Batch account", "Batch accounts", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(logsRetention, "Log Analytics workspace", "Log Analytics workspaces", func(r azureRow) (verdict, Resource) {
			if r.RetentionDays == nil || *r.RetentionDays <= 0 {
				return unsure, d.at(r, "Log retention period was not returned")
			}
			if *r.RetentionDays < 90 {
				return wrong, d.at(r, fmt.Sprintf("Retention is %d days (under 90 days)", *r.RetentionDays))
			}
			return good, d.at(r, "")
		}),
		look(logsAuth, "Log Analytics workspace", "Log Analytics workspaces", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Workspace local authentication is enabled")
		}),
		look(grafanaNetwork, "Managed Grafana workspace", "Managed Grafana", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(grafanaAPIKey, "Managed Grafana workspace", "Managed Grafana", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.APIKey, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(iotHubAuth, "IoT hub", "IoT hubs", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local SAS key authentication is enabled")
		}),
		look(iotHubTLS, "IoT hub", "IoT hubs", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.TLS, []string{"1.2", "1.3"}, []string{"1.0", "1.1"}, r)
		}),
		look(iotHubNetwork, "IoT hub", "IoT hubs", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(databricksNPIP, "Databricks workspace", "Databricks workspaces", func(r azureRow) (verdict, Resource) {
			return d.must(r.NoPublicIP, true, unsure, r, "Secure cluster connectivity (no public IP) is off")
		}),
		look(databricksNetwork, "Databricks workspace", "Databricks workspaces", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(kustoEncryption, "Data Explorer cluster", "Data Explorer clusters", func(r azureRow) (verdict, Resource) {
			return d.must(r.DiskEncryption, true, unsure, r, "Disk encryption is disabled")
		}),
		look(kustoNetwork, "Data Explorer cluster", "Data Explorer clusters", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(kustoOutbound, "Data Explorer cluster", "Data Explorer clusters", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.RestrictOutbound, []string{"Enabled"}, []string{"Disabled"}, r)
		}),
		look(frontDoorWAF, "Front Door WAF policy", "Front Door WAF policies", func(r azureRow) (verdict, Resource) {
			state := strings.TrimSpace(r.WAFState)
			mode := strings.TrimSpace(r.WAFMode)
			switch {
			case strings.EqualFold(state, "Disabled"):
				return wrong, d.at(r, "Front Door WAF policy is disabled")
			case strings.EqualFold(mode, "Detection"):
				return wrong, d.at(r, "Front Door WAF policy is in Detection mode")
			case strings.EqualFold(state, "Enabled") && strings.EqualFold(mode, "Prevention"):
				return good, Resource{}
			default:
				return unsure, d.at(r, strings.TrimSpace(state+" "+mode))
			}
		}),
		look(firewallThreatIntel, "Azure Firewall or policy", "Azure Firewalls", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.ThreatIntelMode, []string{"Deny"}, []string{"Alert", "Off"}, r)
		}),
		look(bastionShareableLink, "Bastion host", "Bastion hosts", func(r azureRow) (verdict, Resource) {
			return d.must(r.ShareableLink, false, unsure, r, "Shareable links are enabled")
		}),
		look(apimNetwork, "API Management service", "API Management services", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(apimTLS, "API Management service", "API Management services", func(r azureRow) (verdict, Resource) {
			props := make(map[string]string, len(r.CustomProps))
			for k, v := range r.CustomProps {
				props[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
			legacy := []struct{ key, label string }{
				{"microsoft.windowsazure.apimanagement.gateway.security.protocols.tls10", "Gateway TLS 1.0"},
				{"microsoft.windowsazure.apimanagement.gateway.security.protocols.tls11", "Gateway TLS 1.1"},
				{"microsoft.windowsazure.apimanagement.gateway.security.protocols.ssl30", "Gateway SSL 3.0"},
				{"microsoft.windowsazure.apimanagement.gateway.security.backend.protocols.tls10", "Backend TLS 1.0"},
				{"microsoft.windowsazure.apimanagement.gateway.security.backend.protocols.tls11", "Backend TLS 1.1"},
			}
			var enabled []string
			missingOrUnknown := false
			for _, p := range legacy {
				val, ok := props[p.key]
				switch {
				case !ok:
					missingOrUnknown = true
				case strings.EqualFold(val, "true"):
					enabled = append(enabled, p.label)
				case strings.EqualFold(val, "false"):
				default:
					missingOrUnknown = true
				}
			}
			if len(enabled) > 0 {
				return wrong, d.at(r, "Legacy protocols enabled: "+strings.Join(enabled, ", "))
			}
			if missingOrUnknown {
				return unsure, d.at(r, "Legacy TLS protocol settings were not all explicitly disabled")
			}
			return good, Resource{}
		}),
		look(apimCiphers, "API Management service", "API Management services", func(r azureRow) (verdict, Resource) {
			props := make(map[string]string, len(r.CustomProps))
			for k, v := range r.CustomProps {
				props[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
			}
			weak := []struct{ key, label string }{
				{"microsoft.windowsazure.apimanagement.gateway.security.ciphers.tripledes168", "3DES cipher"},
				{"microsoft.windowsazure.apimanagement.gateway.security.backend.protocols.ssl30", "Backend SSL 3.0"},
			}
			var enabled []string
			missingOrUnknown := false
			for _, p := range weak {
				val, ok := props[p.key]
				switch {
				case !ok:
					missingOrUnknown = true
				case strings.EqualFold(val, "true"):
					enabled = append(enabled, p.label)
				case strings.EqualFold(val, "false"):
				default:
					missingOrUnknown = true
				}
			}
			if len(enabled) > 0 {
				return wrong, d.at(r, "Weak ciphers or protocols enabled: "+strings.Join(enabled, ", "))
			}
			if missingOrUnknown {
				return unsure, d.at(r, "Weak cipher and backend SSL 3.0 settings were not all explicitly disabled")
			}
			return good, Resource{}
		}),
		look(sqlDBGeoBackup, "SQL database", "SQL databases", func(r azureRow) (verdict, Resource) {
			at := d.at(r, "")
			at.Name = sqlDatabaseResourceName(r)
			val := strings.TrimSpace(r.BackupRedundancy)
			switch {
			case strings.EqualFold(val, "Geo"), strings.EqualFold(val, "GeoZone"):
				return good, Resource{}
			case strings.EqualFold(val, "Local"), strings.EqualFold(val, "Zone"):
				at.Note = "Backup storage redundancy is " + val + " (not geo-redundant)"
				return wrong, at
			default:
				at.Note = val
				return unsure, at
			}
		}),
		look(purviewNetwork, "Purview account", "Purview accounts", func(r azureRow) (verdict, Resource) {
			pub := strings.TrimSpace(r.Network)
			managed := strings.TrimSpace(r.ManagedNetwork)
			pubEnabled := strings.EqualFold(pub, "Enabled")
			managedEnabled := strings.EqualFold(managed, "Enabled")
			switch {
			case pubEnabled && managedEnabled:
				return wrong, d.at(r, "Account and managed resources allow public network access")
			case pubEnabled:
				return wrong, d.at(r, "Account allows public network access")
			case managedEnabled:
				return wrong, d.at(r, "Managed resources allow public network access")
			case strings.EqualFold(pub, "Disabled") && strings.EqualFold(managed, "Disabled"):
				return good, Resource{}
			default:
				return unsure, d.at(r, strings.TrimSpace(pub+" "+managed))
			}
		}),
		look(avdNetwork, "Virtual Desktop host pool", "Virtual Desktop host pools", func(r azureRow) (verdict, Resource) {
			net := strings.TrimSpace(r.Network)
			switch {
			case strings.EqualFold(net, "Disabled"):
				return good, Resource{}
			case strings.EqualFold(net, "Enabled"), strings.EqualFold(net, "EnabledForClientsOnly"), strings.EqualFold(net, "EnabledForSessionHostsOnly"):
				return wrong, d.at(r, "Public network access is "+net)
			default:
				return unsure, d.at(r, net)
			}
		}),
		look(redisEntTLS, "Redis Enterprise cluster", "Redis Enterprise clusters", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.TLS, []string{"1.2", "1.3"}, []string{"1.0", "1.1"}, r)
		}),
		look(mhsmPurge, "Managed HSM", "Managed HSMs", func(r azureRow) (verdict, Resource) {
			return d.must(r.Purge, true, unsure, r, "Purge protection is off")
		}),
		look(mhsmNetwork, "Managed HSM", "Managed HSMs", d.networkOpen),
		look(avdWorkspaceNetwork, "Virtual Desktop workspace", "Virtual Desktop workspaces", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(webScmTLS, "web app", "web apps", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.ScmTLS, []string{"1.2", "1.3"}, []string{"1.0", "1.1"}, r)
		}),
		look(redisEntNetwork, "Redis Enterprise cluster", "Redis Enterprise clusters", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(relayNetwork, "Relay namespace", "Relay namespaces", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled", "SecuredByPerimeter"}, []string{"Enabled"}, r)
		}),
		look(appInsightsAuth, "Application Insights component", "Application Insights", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local instrumentation key authentication is enabled")
		}),
		look(appInsightsQueryNetwork, "Application Insights component", "Application Insights", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.QueryNetwork, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(containerAppEnvNetwork, "Container Apps environment", "Container Apps environments", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		look(botAuth, "Bot service", "Bot services", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local authentication is enabled")
		}),
		look(botNetwork, "Bot service", "Bot services", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled", "SecuredByPerimeter"}, []string{"Enabled"}, r)
		}),
		look(eventGridNSNetwork, "Event Grid namespace", "Event Grid namespaces", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled", "SecuredByPerimeter"}, []string{"Enabled"}, r)
		}),
		look(acsAuth, "Communication Services resource", "Communication Services", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local key authentication is enabled")
		}),
		look(mapsAuth, "Azure Maps account", "Azure Maps accounts", func(r azureRow) (verdict, Resource) {
			return d.must(r.DisableLocalAuth, true, unsure, r, "Local key authentication is enabled")
		}),
		look(staticWebNetwork, "Static Web App", "Static Web Apps", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.Network, []string{"Disabled"}, []string{"Enabled"}, r)
		}),
		storage(storageSFTP, func(r azureRow) (verdict, Resource) {
			sftpOn := r.SFTPEnabled != nil && *r.SFTPEnabled
			localOn := r.LocalUserEnabled != nil && *r.LocalUserEnabled
			switch {
			case sftpOn && localOn:
				return wrong, d.at(r, "SFTP and local users are enabled")
			case sftpOn:
				return wrong, d.at(r, "SFTP is enabled")
			case localOn:
				return wrong, d.at(r, "Local users are enabled")
			case r.SFTPEnabled != nil && !*r.SFTPEnabled && r.LocalUserEnabled != nil && !*r.LocalUserEnabled:
				return good, Resource{}
			case r.HNSEnabled != nil && !*r.HNSEnabled:
				return good, Resource{}
			default:
				return unsure, d.at(r, "")
			}
		}),
		look(pgMySQLBackup, "PostgreSQL or MySQL server", "PostgreSQL and MySQL servers", func(r azureRow) (verdict, Resource) {
			if r.BackupRetentionDays == nil || *r.BackupRetentionDays <= 0 {
				return unsure, d.at(r, "")
			}
			if *r.BackupRetentionDays < 14 {
				return wrong, d.at(r, fmt.Sprintf("Backup retention is %s (minimum 14 days)", count(*r.BackupRetentionDays, "day", "days")))
			}
			return good, Resource{}
		}),
		look(ossDBGeoBackup, "PostgreSQL or MySQL server", "PostgreSQL and MySQL servers", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.GeoRedundantBackup, []string{"Enabled"}, []string{"Disabled"}, r)
		}),
		look(registryExport, "container registry", "container registries", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.ExportPolicy, []string{"disabled"}, []string{"enabled"}, r)
		}),
		look(registrySoftDelete, "container registry", "container registries", func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.SoftDeletePolicy, []string{"enabled"}, []string{"disabled"}, r)
		}),
		judge(sqlFirewall, "SQL firewall rule", "SQL firewall rules", activeSQLRules, d.failed["SQL firewall rules"], d.broadFirewallRule),
		judge(ossDBFirewall, "PostgreSQL or MySQL firewall rule", "PostgreSQL and MySQL firewall rules", activeOSSDBRules, d.failed["PostgreSQL and MySQL firewall rules"], d.broadFirewallRule),
		look(aciPublic, "Container Instances group", "Container Instances", func(r azureRow) (verdict, Resource) {
			if r.HasIPAddress != nil && !*r.HasIPAddress {
				return good, Resource{}
			}
			return d.oneOf(r.IPAddressType, []string{"Private"}, []string{"Public"}, r)
		}),
		judge(vmSSHPassword, "Linux virtual machine", "Linux virtual machines", linuxVMs, d.failed["virtual machines"], d.sshPasswordAuth),
		judge(vmssSSHPassword, "Linux virtual machine scale set", "Linux virtual machine scale sets", linuxVMSS, d.failed["virtual machine scale sets"], d.sshPasswordAuth),
		judge(vmPatchMode, "Windows virtual machine", "Windows virtual machines", windowsVMs, d.failed["virtual machines"], d.windowsVMPatchMode),
		judge(vmLinuxPatchMode, "Linux virtual machine", "Linux virtual machines", linuxVMs, d.failed["virtual machines"], func(r azureRow) (verdict, Resource) {
			return d.oneOf(r.LinuxPatchMode, []string{"AutomaticByPlatform"}, []string{"ImageDefault"}, r)
		}),
		look(vmManagedDisk, "virtual machine", "virtual machines", func(r azureRow) (verdict, Resource) {
			if strings.TrimSpace(r.OSDiskVhd) != "" {
				return wrong, d.at(r, "OS disk uses an unmanaged blob VHD")
			}
			if strings.TrimSpace(r.OSManagedDisk) != "" {
				return good, Resource{}
			}
			return unsure, d.at(r, "OS disk storage profile was not returned")
		}),
		look(vmssAutoUpgrade, "virtual machine scale set", "virtual machine scale sets", func(r azureRow) (verdict, Resource) {
			return d.must(r.AutoOSUpgrade, true, unsure, r, "Automatic OS image upgrades are turned off")
		}),
	}
	return append(out, d.access()...)
}

func isLinuxRow(r azureRow) bool {
	return strings.EqualFold(strings.TrimSpace(r.OSType), "Linux") || (r.HasLinuxConfig != nil && *r.HasLinuxConfig)
}

func isWindowsRow(r azureRow) bool {
	return strings.EqualFold(strings.TrimSpace(r.OSType), "Windows") || (r.HasWindowsConfig != nil && *r.HasWindowsConfig)
}

func (d *azureData) windowsVMPatchMode(r azureRow) (verdict, Resource) {
	mode := strings.TrimSpace(r.WinPatchMode)
	switch {
	case strings.EqualFold(mode, "AutomaticByPlatform"):
		return good, Resource{}
	case strings.EqualFold(mode, "Manual"):
		return wrong, d.at(r, "OS patching is set to Manual")
	case strings.EqualFold(mode, "AutomaticByOS") || mode == "":
		if r.WinAutoUpdates == nil {
			return unsure, d.at(r, mode)
		}
		if *r.WinAutoUpdates {
			return good, Resource{}
		}
		return wrong, d.at(r, "Automatic Windows OS updates are turned off")
	default:
		return unsure, d.at(r, mode)
	}
}

func (d *azureData) sshPasswordAuth(r azureRow) (verdict, Resource) {
	return d.must(r.DisablePasswordAuth, true, unsure, r, "SSH password authentication is enabled")
}

func (d *azureData) broadFirewallRule(r azureRow) (verdict, Resource) {
	start, sErr := netip.ParseAddr(strings.TrimSpace(r.StartIP))
	end, eErr := netip.ParseAddr(strings.TrimSpace(r.EndIP))
	if sErr != nil || eErr != nil {
		return unsure, d.at(r, "")
	}
	s, e := start.Unmap(), end.Unmap()
	switch {
	case s.String() == "0.0.0.0" && e.String() == "0.0.0.0":
		return wrong, d.at(r, "Allows all Azure services across any tenant (0.0.0.0)")
	case s.String() == "0.0.0.0" && e.String() == "255.255.255.255":
		return wrong, d.at(r, "Allows the entire internet (0.0.0.0 to 255.255.255.255)")
	default:
		return good, Resource{}
	}
}

func webBasicAuthResourceName(r azureRow) string {
	name := strings.TrimSpace(r.Name)
	if strings.Contains(name, "/") {
		return name
	}
	id := strings.TrimSpace(r.ID)
	low := strings.ToLower(id)
	const marker = "/sites/"
	idx := strings.Index(low, marker)
	if idx < 0 {
		return name
	}
	rest := id[idx+len(marker):]
	site, _, _ := strings.Cut(rest, "/")
	site = strings.TrimSpace(site)
	if site == "" {
		return name
	}
	if name == "" {
		return site
	}
	return site + "/" + name
}

func sqlDatabaseResourceName(r azureRow) string {
	name := strings.TrimSpace(r.Name)
	if strings.Contains(name, "/") {
		return name
	}
	id := strings.TrimSpace(r.ID)
	low := strings.ToLower(id)
	const marker = "/servers/"
	idx := strings.Index(low, marker)
	if idx < 0 {
		return name
	}
	rest := id[idx+len(marker):]
	server, _, _ := strings.Cut(rest, "/")
	server = strings.TrimSpace(server)
	if server == "" {
		return name
	}
	if name == "" {
		return server
	}
	return server + "/" + name
}

func sqlRuleParentServerID(ruleID string) string {
	low := strings.ToLower(strings.TrimSpace(ruleID))
	parent, _, ok := strings.Cut(low, "/firewallrules/")
	if !ok || parent == "" {
		return ""
	}
	return strings.TrimRight(parent, "/")
}

func logicAppHasHTTPTrigger(triggers map[string]azureLogicTrigger) (hasHTTP, known bool) {
	if triggers == nil {
		return false, false
	}
	for _, trig := range triggers {
		switch strings.ToLower(strings.TrimSpace(trig.Type)) {
		case "request", "manual", "httpwebhook":
			return true, true
		}
	}
	return false, true
}

func classifyLogicIPRange(raw string) verdict {
	s := strings.TrimSpace(raw)
	if s == "" {
		return unsure
	}
	if s == "*" || strings.EqualFold(s, "any") {
		return wrong
	}
	if left, right, isRange := strings.Cut(s, "-"); isRange {
		start, err1 := netip.ParseAddr(strings.TrimSpace(left))
		end, err2 := netip.ParseAddr(strings.TrimSpace(right))
		if err1 != nil || err2 != nil {
			return unsure
		}
		start, end = start.Unmap(), end.Unmap()
		if start.Is4() != end.Is4() {
			return unsure
		}
		if start.Is4() {
			a, b := start.As4(), end.As4()
			s32 := uint32(a[0])<<24 | uint32(a[1])<<16 | uint32(a[2])<<8 | uint32(a[3])
			e32 := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
			if e32 < s32 {
				return unsure
			}
			if uint64(e32)-uint64(s32)+1 > (1 << 24) {
				return wrong
			}
			return good
		}
		if end.Less(start) {
			return unsure
		}
		a, b := start.As16(), end.As16()
		if a[0] != b[0] || a[1] != b[1] {
			return wrong
		}
		return good
	}
	if p, err := netip.ParsePrefix(s); err == nil {
		if (p.Addr().Is4() && p.Bits() < 8) || (p.Addr().Is6() && p.Bits() < 16) {
			return wrong
		}
		return good
	}
	if _, err := netip.ParseAddr(s); err == nil {
		return good
	}
	return unsure
}

func (d *azureData) trustedLaunch(r azureRow) (verdict, Resource) {
	st := strings.TrimSpace(r.SecurityType)
	sbOff := r.SecureBoot != nil && !*r.SecureBoot
	vtpmOff := r.VTPM != nil && !*r.VTPM
	if strings.EqualFold(st, "Standard") {
		return wrong, d.at(r, "Trusted Launch is off (Standard security type)")
	}
	if strings.EqualFold(st, "TrustedLaunch") || strings.EqualFold(st, "ConfidentialVM") {
		switch {
		case sbOff && vtpmOff:
			return wrong, d.at(r, "Secure Boot and vTPM are off")
		case sbOff:
			return wrong, d.at(r, "Secure Boot is off")
		case vtpmOff:
			return wrong, d.at(r, "vTPM is off")
		case r.SecureBoot == nil || r.VTPM == nil:
			return unsure, d.at(r, "")
		}
		return good, Resource{}
	}
	switch {
	case sbOff && vtpmOff:
		return wrong, d.at(r, "Secure Boot and vTPM are off")
	case sbOff:
		return wrong, d.at(r, "Secure Boot is off")
	case vtpmOff:
		return wrong, d.at(r, "vTPM is off")
	case st != "":
		return unsure, d.at(r, st)
	}
	return unsure, d.at(r, "")
}

// owners are who can do everything in one subscription.
type owners struct {
	people, groups, apps map[string]bool
	// unclear is set when somebody owns a management group, and Azure does not say whether that is above this subscription.
	unclear bool
}

// owners finds who owns a subscription, by itself or through a management group above it. Resource Graph lists assignments on
// every group that the app may see.
func (d *azureData) ownersOf(id string) owners {
	o := owners{map[string]bool{}, map[string]bool{}, map[string]bool{}, false}
	for _, r := range d.rows["role assignments"] {
		if group, ok := strings.CutPrefix(r.Scope, "/providers/microsoft.management/managementgroups/"); ok {
			if d.parents[id] == nil {
				o.unclear = true
				continue
			}
			if !slices.ContainsFunc(d.parents[id], func(p string) bool { return strings.EqualFold(p, group) }) {
				continue
			}
		} else if r.Scope != "/" && !strings.EqualFold(r.Scope, "/subscriptions/"+id) {
			continue
		}
		switch {
		case strings.EqualFold(r.Kind, "ServicePrincipal"):
			o.apps[r.Who] = true
		case r.Role != ownerRole:
		case strings.EqualFold(r.Kind, "Group"):
			o.groups[r.Who] = true
		default:
			o.people[r.Who] = true
		}
	}
	return o
}

// access looks at who can do everything in a subscription, and at what watches over it.
func (d *azureData) access() []Finding {
	ids := slices.Sorted(maps.Keys(d.subscriptions))
	broken := d.failed["role assignments"]
	plans := map[string]string{}
	for _, r := range d.rows["Defender plans"] {
		plans[r.Subscription+"|"+strings.ToLower(r.Name)] = r.Tier
	}
	return []Finding{
		judge(fewOwners, "subscription", "subscriptions", ids, broken, func(id string) (verdict, Resource) {
			o := d.ownersOf(id)
			at := Resource{ID: "/subscriptions/" + id, Name: d.subscriptions[id]}
			switch n := len(o.people) + len(o.groups); {
			case n > 3:
				at.Note = count(n, "owner", "owners") + ", where a group counts as one"
				return wrong, at
			case o.unclear:
				at.Note = "Somebody owns a management group, and Azure does not say whether it is above this one"
			case len(o.groups) > 0:
				at.Note = "Look at how many people are in " + count(len(o.groups), "group that is an owner", "groups that are owners")
			case n == 0:
				at.Note = "No owner was listed"
			default:
				return good, at
			}
			return unsure, at
		}),
		judge(ownerApps, "subscription", "subscriptions", ids, broken, func(id string) (verdict, Resource) {
			o := d.ownersOf(id)
			at := Resource{ID: "/subscriptions/" + id, Name: d.subscriptions[id], Note: count(len(o.apps), "app", "apps")}
			switch {
			case len(o.apps) > 0:
				return wrong, at
			case o.unclear:
				at.Note = "Somebody owns a management group, and Azure does not say whether it is above this one"
				return unsure, at
			case len(o.people)+len(o.groups) == 0:
				at.Note = "Nobody was listed as an owner"
				return unsure, at
			}
			return good, at
		}),
		judge(defenderPlans, "subscription", "subscriptions", ids, d.failed["Defender plans"], func(id string) (verdict, Resource) {
			var off, unknown []string
			for _, p := range planFor {
				hasResource := false
				anyFailed := false
				for _, area := range p.areas {
					if d.failed[area] != nil {
						anyFailed = true
						continue
					}
					if slices.ContainsFunc(d.rows[area], func(r azureRow) bool { return r.Subscription == id }) {
						hasResource = true
					}
				}
				if hasResource {
					switch tier := strings.TrimSpace(plans[id+"|"+strings.ToLower(p.plan)]); {
					case strings.EqualFold(tier, "Standard"):
					case strings.EqualFold(tier, "Free"):
						off = append(off, p.says)
					default:
						unknown = append(unknown, p.says)
					}
				} else if anyFailed {
					unknown = append(unknown, p.says)
				}
			}
			at := Resource{ID: "/subscriptions/" + id, Name: d.subscriptions[id], Note: "It does not watch " + strings.Join(off, ", ")}
			if len(off) > 0 {
				return wrong, at
			}
			if at.Note = "It does not say about " + strings.Join(unknown, ", "); len(unknown) > 0 {
				return unsure, at
			}
			return good, at
		}),
		judge(defenderARM, "subscription", "subscriptions", ids, d.failed["Defender plans"], func(id string) (verdict, Resource) {
			at := Resource{ID: "/subscriptions/" + id, Name: d.subscriptions[id]}
			switch tier := strings.TrimSpace(plans[id+"|arm"]); {
			case strings.EqualFold(tier, "Standard"):
				return good, at
			case strings.EqualFold(tier, "Free"):
				at.Note = "Defender for Resource Manager is on the Free tier"
				return wrong, at
			case tier == "":
				at.Note = "Defender for Resource Manager pricing tier was not reported"
				return unsure, at
			default:
				at.Note = "Unrecognised tier: " + tier
				return unsure, at
			}
		}),
		judge(defenderCSPM, "subscription", "subscriptions", ids, d.failed["Defender plans"], func(id string) (verdict, Resource) {
			at := Resource{ID: "/subscriptions/" + id, Name: d.subscriptions[id]}
			switch tier := strings.TrimSpace(plans[id+"|cloudposture"]); {
			case strings.EqualFold(tier, "Standard"):
				return good, at
			case strings.EqualFold(tier, "Free"):
				at.Note = "Defender Cloud Security Posture Management is on the Free tier"
				return wrong, at
			case tier == "":
				at.Note = "Defender Cloud Security Posture Management pricing tier was not reported"
				return unsure, at
			default:
				at.Note = "Unrecognised tier: " + tier
				return unsure, at
			}
		}),
		judge(defenderContacts, "subscription", "subscriptions", ids, d.failed["Defender security contacts"], func(id string) (verdict, Resource) {
			at := Resource{ID: "/subscriptions/" + id, Name: d.subscriptions[id]}
			var contacts []azureRow
			for _, r := range d.rows["Defender security contacts"] {
				if strings.EqualFold(r.Subscription, id) {
					contacts = append(contacts, r)
				}
			}
			if len(contacts) == 0 {
				at.Note = "No Defender for Cloud security contact is configured"
				return wrong, at
			}
			sawUnsure := false
			unsureNote := ""
			wrongNote := ""
			for _, r := range contacts {
				v, note := judgeSecurityContact(r)
				switch v {
				case good:
					return good, at
				case unsure:
					if !sawUnsure {
						sawUnsure, unsureNote = true, note
					}
				default:
					if wrongNote == "" {
						wrongNote = note
					}
				}
			}
			if sawUnsure {
				at.Note = unsureNote
				return unsure, at
			}
			at.Note = wrongNote
			return wrong, at
		}),
		judge(defenderMDE, "subscription", "subscriptions", ids, d.failed["Defender settings"], func(id string) (verdict, Resource) {
			return d.defenderIntegration(id, "WDATP", "Defender for Endpoint")
		}),
		judge(defenderMDA, "subscription", "subscriptions", ids, d.failed["Defender settings"], func(id string) (verdict, Resource) {
			return d.defenderIntegration(id, "MCAS", "Defender for Cloud Apps")
		}),
		judge(activityLogAlerts, "subscription", "subscriptions", ids, d.failed["Activity log alerts"], func(id string) (verdict, Resource) {
			at := Resource{ID: "/subscriptions/" + id, Name: d.subscriptions[id]}
			required := []struct {
				label string
				op    string
			}{
				{"Policy assignments", "microsoft.authorization/policyassignments/write"},
				{"NSG changes", "microsoft.network/networksecuritygroups/write"},
				{"Security solutions", "microsoft.security/securitysolutions/write"},
				{"SQL firewall rules", "microsoft.sql/servers/firewallrules/write"},
			}
			var missing []string
			for _, req := range required {
				covered := false
				for _, r := range d.rows["Activity log alerts"] {
					if alertMatchesOperation(r, id, req.op) {
						covered = true
						break
					}
				}
				if !covered {
					missing = append(missing, req.label)
				}
			}
			if len(missing) > 0 {
				at.Note = "Missing enabled subscription alerts for: " + strings.Join(missing, ", ")
				return wrong, at
			}
			return good, at
		}),
	}
}

func (d *azureData) defenderIntegration(subID, settingName, label string) (verdict, Resource) {
	at := Resource{ID: "/subscriptions/" + subID, Name: d.subscriptions[subID]}
	for _, r := range d.rows["Defender settings"] {
		if strings.EqualFold(r.Subscription, subID) && strings.EqualFold(r.Name, settingName) {
			if r.Enabled == nil {
				at.Note = label + " integration setting was not reported"
				return unsure, at
			}
			if *r.Enabled {
				return good, at
			}
			at.Note = fmt.Sprintf("%s (%s) integration is disabled", label, settingName)
			return wrong, at
		}
	}
	at.Note = label + " integration setting was not reported"
	return unsure, at
}

func alertLeafMatches(leaf azureAlertLeaf, want string) bool {
	if leaf.Equals != "" && strings.EqualFold(strings.TrimSpace(leaf.Equals), want) {
		return true
	}
	for _, v := range leaf.ContainsAny {
		if strings.EqualFold(strings.TrimSpace(v), want) {
			return true
		}
	}
	return false
}

func alertMatchesOperation(r azureRow, subID, targetOp string) bool {
	if r.Enabled == nil || !*r.Enabled {
		return false
	}
	hasActionGroup := false
	for _, ag := range r.ActionGroups {
		if strings.TrimSpace(ag.ActionGroupID) != "" {
			hasActionGroup = true
			break
		}
	}
	if !hasActionGroup {
		return false
	}
	wantScope := "/subscriptions/" + strings.ToLower(strings.TrimSpace(subID))
	inScope := false
	for _, sc := range r.Scopes {
		if strings.EqualFold(strings.TrimRight(strings.TrimSpace(sc), "/"), wantScope) {
			inScope = true
			break
		}
	}
	if !inScope || r.AlertCondition == nil || len(r.AlertCondition.AllOf) == 0 {
		return false
	}
	targetType := targetOp
	if idx := strings.LastIndex(targetOp, "/"); idx > 0 {
		targetType = targetOp[:idx]
	}
	sawAdminCategory := false
	sawOpConstraint := false
	opMatched := false
	sawResourceTypeConstraint := false
	resourceTypeMatched := false

	inspectLeaf := func(leaf azureAlertLeaf) (ok bool) {
		field := strings.ToLower(strings.TrimSpace(leaf.Field))
		switch field {
		case "resourcegroup", "resourceid":
			return false
		case "category":
			if !alertLeafMatches(leaf, "Administrative") {
				return false
			}
			sawAdminCategory = true
		case "operationname":
			sawOpConstraint = true
			if alertLeafMatches(leaf, targetOp) {
				opMatched = true
			} else {
				return false
			}
		case "resourcetype":
			sawResourceTypeConstraint = true
			if alertLeafMatches(leaf, targetType) {
				resourceTypeMatched = true
			} else {
				return false
			}
		}
		return true
	}

	for _, leaf := range r.AlertCondition.AllOf {
		if len(leaf.AnyOf) > 0 {
			anyOp := false
			anyOpMatched := false
			anyType := false
			anyTypeMatched := false
			anyCat := false
			anyCatMatched := false
			for _, sub := range leaf.AnyOf {
				f := strings.ToLower(strings.TrimSpace(sub.Field))
				switch f {
				case "resourcegroup", "resourceid":
					return false
				case "operationname":
					anyOp = true
					if alertLeafMatches(sub, targetOp) {
						anyOpMatched = true
					}
				case "resourcetype":
					anyType = true
					if alertLeafMatches(sub, targetType) {
						anyTypeMatched = true
					}
				case "category":
					anyCat = true
					if alertLeafMatches(sub, "Administrative") {
						anyCatMatched = true
					}
				}
			}
			if anyCat {
				if !anyCatMatched {
					return false
				}
				sawAdminCategory = true
			}
			if anyOp {
				sawOpConstraint = true
				if anyOpMatched {
					opMatched = true
				} else {
					return false
				}
			}
			if anyType {
				sawResourceTypeConstraint = true
				if anyTypeMatched {
					resourceTypeMatched = true
				} else {
					return false
				}
			}
			continue
		}
		if !inspectLeaf(leaf) {
			return false
		}
	}
	if opMatched {
		return true
	}
	return sawAdminCategory && !sawOpConstraint && (!sawResourceTypeConstraint || resourceTypeMatched)
}

func judgeSecurityContact(r azureRow) (verdict, string) {
	if r.ContactEnabled != nil && !*r.ContactEnabled {
		return wrong, "Security contact is disabled"
	}
	hasEmail := false
	for _, part := range strings.FieldsFunc(r.ContactEmails, func(ch rune) bool { return ch == ';' || ch == ',' }) {
		if strings.Contains(strings.TrimSpace(part), "@") {
			hasEmail = true
			break
		}
	}
	hasRoleRecipient := false
	if strings.EqualFold(strings.TrimSpace(r.RoleNotifyState), "On") {
		for _, role := range r.NotifyRoles {
			if strings.TrimSpace(role) != "" {
				hasRoleRecipient = true
				break
			}
		}
	}
	if !hasEmail && !hasRoleRecipient {
		return wrong, "No notification email address or role recipient is configured"
	}
	validAlertSev := func(sev string) bool {
		switch strings.ToLower(strings.TrimSpace(sev)) {
		case "low", "medium", "high":
			return true
		default:
			return false
		}
	}
	if r.NotifySources != nil {
		for _, src := range *r.NotifySources {
			if strings.EqualFold(strings.TrimSpace(src.SourceType), "Alert") {
				if validAlertSev(src.MinimalSeverity) {
					return good, ""
				}
				return unsure, "Unrecognised alert minimal severity: " + strings.TrimSpace(src.MinimalSeverity)
			}
		}
		return wrong, "Alert notifications are turned off"
	}
	if state := strings.TrimSpace(r.AlertState); state != "" {
		switch {
		case strings.EqualFold(state, "Off"):
			return wrong, "Alert notifications are turned off"
		case strings.EqualFold(state, "On"):
			sev := strings.TrimSpace(r.AlertMinSev)
			if sev == "" {
				return unsure, "Alert notification minimal severity was not reported"
			}
			if validAlertSev(sev) {
				return good, ""
			}
			return unsure, "Unrecognised alert minimal severity: " + sev
		default:
			return unsure, "Unrecognised alert notification state: " + state
		}
	}
	return unsure, "Alert notification configuration was not reported"
}

func (d *azureData) advice() []Advice {
	out := []Advice{}
	for _, r := range d.rows["recommendations"] {
		if _, known := rank[r.Severity]; known && r.Title != "" {
			out = append(out, Advice{Title: r.Title, Severity: r.Severity, Resources: r.Resources})
		}
	}
	slices.SortFunc(out, func(a, b Advice) int {
		return cmp.Or(cmp.Compare(rank[a.Severity], rank[b.Severity]), cmp.Compare(b.Resources, a.Resources), cmp.Compare(a.Title, b.Title))
	})
	return out
}

// graphQuerier runs one Resource Graph query and returns every row.
type graphQuerier func(ctx context.Context, query string) ([]azureRow, error)

// errNoSubscriptions is not a clean bill of health.
var errNoSubscriptions = errors.New("the app cannot read any Azure subscription. Give it the Reader role, on your root management group or on each subscription")

func readAzure(ctx context.Context, ask graphQuerier, now time.Time) (*Snapshot, error) {
	d := &azureData{subscriptions: map[string]string{}, parents: map[string][]string{}, rows: map[string][]azureRow{}, failed: map[string]error{}}
	subscriptions, err := ask(ctx, "resourcecontainers | where type =~ 'microsoft.resources/subscriptions' | project id, name, subscription = subscriptionId, parents = properties.managementGroupAncestorsChain")
	if err != nil {
		return nil, err
	}
	if len(subscriptions) == 0 {
		return nil, errNoSubscriptions
	}
	snap := &Snapshot{Service: Azure, Mode: "live", SyncedAt: now.UTC(), Scope: []string{}, Unread: map[string]string{}}
	for _, s := range subscriptions {
		d.subscriptions[s.Subscription] = cmp.Or(s.Name, s.Subscription)
		for _, p := range s.Parents {
			d.parents[s.Subscription] = append(d.parents[s.Subscription], p.Name)
		}
		snap.Scope = append(snap.Scope, cmp.Or(s.Name, s.Subscription))
	}
	slices.Sort(snap.Scope)
	for _, a := range azureAreas {
		rows, err := ask(ctx, a.query)
		if err != nil {
			// Something that is allowed to answer says no. Something that does not answer will not answer the next question.
			var no *refusal
			if ctx.Err() != nil || !errors.As(err, &no) && !errors.Is(err, errPart) {
				return nil, cmp.Or(ctx.Err(), err)
			}
			d.failed[a.name], snap.Unread[a.name] = err, err.Error()
			continue
		}
		d.rows[a.name] = rows
	}
	snap.Findings, snap.Advice = d.findings(), d.advice()
	return snap, nil
}
