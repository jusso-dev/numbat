package cloud

// The names and defaults of these settings are from Microsoft's reference for each kind of resource, such as
// https://learn.microsoft.com/en-us/azure/templates/microsoft.storage/storageaccounts.
var (
	storagePublic = Check{ID: "AZ-STORAGE-PUBLIC", Service: Azure, Area: "Storage", Severity: "high", Title: "Storage accounts do not allow anonymous access", Problem: "Storage accounts allow anonymous access",
		Why: "Somebody can then make a container public, and anyone on the internet can read what is in it.",
		Fix: "In the storage account, under Configuration, turn off Allow Blob anonymous access. Check first that no website reads from it without signing in.", Learn: "https://learn.microsoft.com/azure/storage/blobs/anonymous-read-access-prevent"}
	storageHTTPS = Check{ID: "AZ-STORAGE-HTTPS", Service: Azure, Area: "Storage", Severity: "medium", Title: "Storage accounts only accept encrypted connections", Problem: "Storage accounts accept connections without encryption",
		Why: "Without encryption, anybody between the two ends can read and change what is sent.",
		Fix: "In the storage account, under Configuration, turn on Secure transfer required.", Learn: "https://learn.microsoft.com/azure/storage/common/storage-require-secure-transfer"}
	storageTLS = Check{ID: "AZ-STORAGE-TLS", Service: Azure, Area: "Storage", Severity: "medium", Title: "Storage accounts require TLS 1.2 or newer", Problem: "Storage accounts allow older TLS versions",
		Why: "Older versions of TLS have known weaknesses that let attackers read or change data in transit.",
		Fix: "In the storage account, under Configuration, set Minimum TLS version to Version 1.2 or Version 1.3.", Learn: "https://learn.microsoft.com/azure/storage/common/transport-layer-security-configure-minimum-version"}
	storageNetwork = Check{ID: "AZ-STORAGE-NETWORK", Service: Azure, Area: "Storage", Severity: "medium", Title: "Storage accounts only answer the networks that need them", Problem: "Storage accounts answer every network",
		Why: "A key or a link that leaks then works from anywhere in the world.",
		Fix: "In the storage account, under Networking, choose selected networks or private endpoints.", Learn: "https://learn.microsoft.com/azure/storage/common/storage-network-security"}
	storageKeys = Check{ID: "AZ-STORAGE-KEYS", Service: Azure, Area: "Storage", Severity: "low", Title: "Storage accounts cannot be opened with a key", Problem: "Storage accounts can be opened with a key",
		Why: "A key opens everything in the account, does not say who used it, and works until somebody changes it.",
		Fix: "Move what uses a key to Entra ID. Then turn off Allow storage account key access, under Configuration.", Learn: "https://learn.microsoft.com/azure/storage/common/shared-key-authorization-prevent"}
	storageCrossTenant = Check{ID: "AZ-STORAGE-CROSS-TENANT", Service: Azure, Area: "Storage", Severity: "medium", Title: "Storage accounts block cross-tenant replication", Problem: "Storage accounts allow cross-tenant object replication",
		Why: "Cross-tenant replication lets data be copied automatically to storage accounts owned by another Entra ID tenant.",
		Fix: "In the storage account, under Configuration, turn off Allow cross-tenant replication unless a partner replication policy is required.", Learn: "https://learn.microsoft.com/azure/storage/blobs/object-replication-prevent-cross-tenant-policies"}
	storageSASPolicy = Check{ID: "AZ-STORAGE-SAS-POLICY", Service: Azure, Area: "Storage", Severity: "medium", Title: "Storage accounts with shared keys enforce a SAS expiration policy", Problem: "Storage accounts allow long-lived or unrestricted SAS tokens",
		Why: "Without a SAS expiration policy, leaked shared access signatures can grant access to storage data for months or years.",
		Fix: "Disable shared key access, or configure a SAS expiration policy of 7 days or less under Configuration on the storage account.", Learn: "https://learn.microsoft.com/azure/storage/common/sas-expiration-policy"}
	storageKeyRotation = Check{ID: "AZ-STORAGE-KEY-ROTATION", Service: Azure, Area: "Storage", Severity: "medium", Title: "Storage accounts with shared keys set a key rotation reminder of 90 days or less", Problem: "Storage accounts with shared keys have no key rotation reminder or exceed 90 days",
		Why: "Long-lived storage access keys widen the impact of a leaked key if shared key access remains enabled.",
		Fix: "Disable shared key access, or configure a key rotation reminder period of 90 days or less under Configuration on the storage account.", Learn: "https://learn.microsoft.com/azure/storage/common/storage-account-keys-manage"}
	storageInfraEncryption = Check{ID: "AZ-STORAGE-INFRA-ENCRYPTION", Service: Azure, Area: "Storage", Severity: "low", Title: "Storage accounts enable infrastructure double encryption", Problem: "Storage accounts do not enable infrastructure encryption",
		Why: "Infrastructure encryption adds a second independent layer of encryption at the storage service infrastructure level for defence in depth.",
		Fix: "Enable infrastructure encryption when creating new storage accounts (properties.encryption.requireInfrastructureEncryption = true).", Learn: "https://learn.microsoft.com/azure/storage/common/infrastructure-encryption-enable"}

	diskPublic = Check{ID: "AZ-DISK-PUBLIC", Service: Azure, Area: "Compute", Severity: "high", Title: "Managed disks do not allow public network access", Problem: "Managed disks allow public network access",
		Why: "Anyone who obtains a shared access link or sufficient disk permission can export a copy of the disk from anywhere on the internet.",
		Fix: "In the disk, under Networking, turn off public access and choose private access or deny all network access.", Learn: "https://learn.microsoft.com/azure/virtual-machines/disks-enable-private-links-for-import-export-portal"}
	snapshotPublic = Check{ID: "AZ-SNAPSHOT-PUBLIC", Service: Azure, Area: "Compute", Severity: "high", Title: "Disk snapshots do not allow public network access", Problem: "Disk snapshots allow public network access",
		Why: "Anyone who obtains a shared access link or snapshot export permission can download a copy of the snapshot from anywhere on the internet.",
		Fix: "In the snapshot, under Networking, set networkAccessPolicy to DenyAll or AllowPrivate so exports are not reachable over the public internet.", Learn: "https://learn.microsoft.com/azure/virtual-machines/disks-enable-private-links-for-import-export-portal"}
	vmEncryptionAtHost = Check{ID: "AZ-VM-ENCRYPTION-HOST", Service: Azure, Area: "Compute", Severity: "medium", Title: "Virtual machines turn on encryption at host", Problem: "Virtual machines do not encrypt disks at the host",
		Why: "Without encryption at host, temporary disks and data written to host caches are not encrypted end to end on the host hardware.",
		Fix: "Turn on encryption at host for the virtual machine, or redeploy it with encryptionAtHost set to true.", Learn: "https://learn.microsoft.com/azure/virtual-machines/disk-encryption"}
	vmTrustedLaunch = Check{ID: "AZ-VM-TRUSTED-LAUNCH", Service: Azure, Area: "Compute", Severity: "medium", Title: "Virtual machines use Trusted Launch with Secure Boot and vTPM", Problem: "Virtual machines do not use Trusted Launch with Secure Boot and vTPM",
		Why: "Without Trusted Launch, Secure Boot and vTPM, bootkits and tampered firmware are harder to prevent and detect.",
		Fix: "Use a Generation 2 image with securityType set to TrustedLaunch (or ConfidentialVM), and turn on Secure Boot and vTPM.", Learn: "https://learn.microsoft.com/azure/virtual-machines/trusted-launch"}
	batchAuth = Check{ID: "AZ-BATCH-AUTH", Service: Azure, Area: "Compute", Severity: "medium", Title: "Batch accounts disable shared key authentication", Problem: "Batch accounts allow shared key authentication",
		Why: "Shared account keys bypass Entra ID sign-in, MFA and central role reviews until rotated.",
		Fix: "Move Batch clients to Entra ID authentication, then remove SharedKey from allowedAuthenticationModes.", Learn: "https://learn.microsoft.com/azure/batch/batch-aad-auth"}
	batchNetwork = Check{ID: "AZ-BATCH-NETWORK", Service: Azure, Area: "Compute", Severity: "medium", Title: "Batch accounts have no public address", Problem: "Batch accounts allow public network access",
		Why: "Public Batch endpoints expose job and pool control APIs to callers from anywhere on the internet.",
		Fix: "Connect clients through private endpoints on the Batch account, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/batch/private-connectivity"}

	remoteAccess = Check{ID: "AZ-NETWORK-REMOTE", Service: Azure, Area: "Network", Severity: "high", Title: "No network security group lets the internet reach remote access", Problem: "A network security group lets the internet reach remote access",
		Why: "Ransomware groups look for open Remote Desktop and SSH all day, and try stolen passwords on them.",
		Fix: "Remove the rule, or allow only your own addresses. Use Azure Bastion, just-in-time access or a VPN instead.", Learn: "https://learn.microsoft.com/azure/security/fundamentals/network-best-practices#disable-rdpssh-access-to-virtual-machines"}
	databasePorts = Check{ID: "AZ-NETWORK-DATABASE", Service: Azure, Area: "Network", Severity: "high", Title: "No network security group lets the internet reach databases and file shares", Problem: "A network security group lets the internet reach databases or file shares",
		Why: "They hold your data, and are not made to be reached by strangers.",
		Fix: "Remove the rule, or allow only the servers that need it.", Learn: "https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview"}
	nicNoNSG = Check{ID: "AZ-NETWORK-NO-NSG", Service: Azure, Area: "Network", Severity: "high", Title: "Public network interfaces sit behind a network security group", Problem: "A public network interface has no network security group",
		Why: "Without a network security group on the interface or its subnet, every open port on the machine can be reached from the internet.",
		Fix: "Attach a network security group to the network interface or its subnet and allow only required traffic.", Learn: "https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview"}
	subnetNoNSG = Check{ID: "AZ-SUBNET-NO-NSG", Service: Azure, Area: "Network", Severity: "high", Title: "Virtual network workload subnets attach a network security group", Problem: "Virtual network subnets have no network security group attached",
		Why: "Without a subnet-level network security group, workloads deployed into the subnet lack default east-west and ingress traffic filtering.",
		Fix: "Attach a network security group to each workload subnet (skipping platform-managed subnets such as GatewaySubnet, AzureFirewallSubnet and RouteServerSubnet).", Learn: "https://learn.microsoft.com/azure/virtual-network/network-security-groups-overview"}
	appGatewayWAF = Check{ID: "AZ-APPGW-WAF", Service: Azure, Area: "Network", Severity: "high", Title: "Application Gateways run a Web Application Firewall in Prevention mode", Problem: "Application Gateways do not block attacks with a Web Application Firewall",
		Why: "Without a Web Application Firewall in Prevention mode, common web attacks reach backend applications unfiltered.",
		Fix: "Use a WAF_v2 Application Gateway with a linked WAF policy enabled in Prevention mode.", Learn: "https://learn.microsoft.com/azure/web-application-firewall/ag/ag-overview"}
	appGatewayTLS = Check{ID: "AZ-APPGW-TLS", Service: Azure, Area: "Network", Severity: "medium", Title: "Application Gateways require TLS 1.2 or newer", Problem: "Application Gateways allow older TLS versions",
		Why: "Older versions of TLS have known weaknesses that expose traffic between clients and the gateway.",
		Fix: "Set the Application Gateway SSL policy to AppGwSslPolicy20220101S or a custom policy with minProtocolVersion set to TLSv1_2 or TLSv1_3.", Learn: "https://learn.microsoft.com/azure/application-gateway/application-gateway-ssl-policy-overview"}
	frontDoorWAF = Check{ID: "AZ-FRONTDOOR-WAF", Service: Azure, Area: "Network", Severity: "high", Title: "Front Door WAF policies run in Prevention mode", Problem: "Front Door WAF policies are disabled or only detect attacks",
		Why: "When a Front Door WAF policy is disabled or in Detection mode, web attacks pass through to backend origins without being blocked.",
		Fix: "In the Front Door WAF policy settings, set enabledState to Enabled and mode to Prevention.", Learn: "https://learn.microsoft.com/azure/web-application-firewall/afds/afds-overview"}
	firewallThreatIntel = Check{ID: "AZ-FIREWALL-THREATINTEL", Service: Azure, Area: "Network", Severity: "medium", Title: "Azure Firewalls block known malicious traffic", Problem: "Azure Firewalls do not set Threat Intelligence to Deny mode",
		Why: "In Alert or Off mode, Azure Firewall does not stop connections to known malicious IP addresses, FQDNs and URLs.",
		Fix: "Set threatIntelMode to Deny on the Azure Firewall or its Firewall Policy.", Learn: "https://learn.microsoft.com/azure/firewall/threat-intel"}
	bastionShareableLink = Check{ID: "AZ-BASTION-SHAREABLE-LINK", Service: Azure, Area: "Network", Severity: "high", Title: "Azure Bastion hosts disable shareable links", Problem: "Azure Bastion hosts allow shareable links to internal virtual machines",
		Why: "Shareable links let anyone who obtains the URL open RDP or SSH sessions to private virtual machines without signing in through the Azure portal.",
		Fix: "Set enableShareableLink to false on the Azure Bastion host and remove any existing shareable links.", Learn: "https://learn.microsoft.com/azure/bastion/shareable-link"}
	apimNetwork = Check{ID: "AZ-APIM-NETWORK", Service: Azure, Area: "Network", Severity: "medium", Title: "API Management services have no public address", Problem: "API Management services allow public network access",
		Why: "Public API Management endpoints widen the attack surface for management and gateway APIs.",
		Fix: "Use private endpoints on the API Management service, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/api-management/private-endpoint"}
	apimTLS = Check{ID: "AZ-APIM-TLS", Service: Azure, Area: "Network", Severity: "medium", Title: "API Management services disable TLS 1.0, TLS 1.1 and SSL 3.0", Problem: "API Management services allow older TLS or SSL protocols",
		Why: "TLS 1.0, TLS 1.1 and SSL 3.0 have known weaknesses that expose API traffic and credentials in transit.",
		Fix: "Under Protocol settings in API Management, disable TLS 1.0, TLS 1.1 and SSL 3.0 on both the client gateway and backend.", Learn: "https://learn.microsoft.com/azure/api-management/api-management-howto-manage-protocols-ciphers"}
	apimCiphers = Check{ID: "AZ-APIM-CIPHERS", Service: Azure, Area: "Network", Severity: "medium", Title: "API Management services disable 3DES cipher and backend SSL 3.0", Problem: "API Management services allow the 3DES cipher suite or backend SSL 3.0",
		Why: "Triple DES (3DES) and SSL 3.0 are deprecated and vulnerable to downgrade and block-collision attacks against API traffic.",
		Fix: "Under Protocol settings in API Management, disable Ciphers.TripleDes168 and Backend.Protocols.Ssl30.", Learn: "https://learn.microsoft.com/azure/api-management/api-management-howto-manage-protocols-ciphers"}

	vaultPurge = Check{ID: "AZ-VAULT-PURGE", Service: Azure, Area: "Secrets", Severity: "medium", Title: "Deleted secrets can always be brought back", Problem: "Deleted secrets can be lost for good",
		Why: "Somebody who gets in can delete your keys for good, and with them everything that they encrypt.",
		Fix: "In the key vault, under Properties, turn on purge protection. It cannot be turned off again.", Learn: "https://learn.microsoft.com/azure/key-vault/general/soft-delete-overview#purge-protection"}
	vaultSoftDelete = Check{ID: "AZ-VAULT-SOFTDELETE", Service: Azure, Area: "Secrets", Severity: "medium", Title: "Key vaults have soft delete turned on", Problem: "Key vaults do not keep deleted secrets",
		Why: "Without soft delete, a deleted key or secret is gone straight away and cannot be recovered.",
		Fix: "Turn on soft delete for the key vault under Properties so deleted items are retained for recovery.", Learn: "https://learn.microsoft.com/azure/key-vault/general/soft-delete-overview"}
	vaultRetention = Check{ID: "AZ-VAULT-RETENTION", Service: Azure, Area: "Secrets", Severity: "medium", Title: "Key vaults retain soft-deleted items for at least 90 days", Problem: "Key vaults retain soft-deleted items for fewer than 90 days",
		Why: "Short soft-delete retention windows leave too little time to detect accidental deletion or malicious key wiping before items purge permanently.",
		Fix: "Set softDeleteRetentionInDays to 90 days on the key vault so deleted keys, secrets and certificates stay recoverable.", Learn: "https://learn.microsoft.com/azure/key-vault/general/soft-delete-overview"}
	vaultRBAC = Check{ID: "AZ-VAULT-RBAC", Service: Azure, Area: "Secrets", Severity: "medium", Title: "Key vaults use Azure RBAC for access", Problem: "Key vaults use legacy access policies instead of Azure RBAC",
		Why: "Access policies cannot be scoped to individual secrets or managed cleanly with central role reviews and Privileged Identity Management.",
		Fix: "In the key vault, under Access configuration, choose Azure role-based access control after assigning roles to the people and apps that need them.", Learn: "https://learn.microsoft.com/azure/key-vault/general/rbac-guide"}
	vaultNetwork = Check{ID: "AZ-VAULT-NETWORK", Service: Azure, Area: "Secrets", Severity: "medium", Title: "Key vaults only answer the networks that need them", Problem: "Key vaults answer every network",
		Why: "A stolen sign-in then works on your secrets from anywhere in the world.",
		Fix: "In the key vault, under Networking, choose selected networks or private endpoints.", Learn: "https://learn.microsoft.com/azure/key-vault/general/network-security"}
	appConfigAuth = Check{ID: "AZ-APPCONFIG-AUTH", Service: Azure, Area: "Secrets", Severity: "medium", Title: "App Configuration stores disable local access keys", Problem: "App Configuration stores allow local access key authentication",
		Why: "Shared access keys bypass Entra ID sign-in, MFA and central role reviews until rotated.",
		Fix: "Move applications to Entra ID roles or managed identities, then set disableLocalAuth to true on the App Configuration store.", Learn: "https://learn.microsoft.com/azure/azure-app-configuration/concept-enable-rbac"}
	appConfigNetwork = Check{ID: "AZ-APPCONFIG-NETWORK", Service: Azure, Area: "Secrets", Severity: "medium", Title: "App Configuration stores have no public address", Problem: "App Configuration stores allow public network access",
		Why: "Public endpoints expose application configuration data to anyone holding a leaked key or token.",
		Fix: "Use private endpoints on the App Configuration store, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/azure-app-configuration/concept-private-endpoint"}
	appConfigPurge = Check{ID: "AZ-APPCONFIG-PURGE", Service: Azure, Area: "Secrets", Severity: "medium", Title: "App Configuration stores enable purge protection", Problem: "App Configuration stores allow deleted stores to be permanently purged immediately",
		Why: "Without purge protection, an attacker or mistaken operator can permanently wipe configuration stores during the soft-delete retention window.",
		Fix: "Set enablePurgeProtection to true on the App Configuration store.", Learn: "https://learn.microsoft.com/azure/azure-app-configuration/concept-soft-delete"}

	backupSoftDelete = Check{ID: "AZ-BACKUP-SOFTDELETE", Service: Azure, Area: "Backups", Severity: "high", Title: "Recovery Services vaults keep soft delete turned on", Problem: "Recovery Services vaults have soft delete turned off",
		Why: "If soft delete is off, an attacker with vault access can delete recovery points straight away and block ransomware recovery.",
		Fix: "In the Recovery Services vault, under Properties and Security settings, turn on Soft Delete (or AlwaysON).", Learn: "https://learn.microsoft.com/azure/backup/backup-azure-security-feature-cloud"}
	backupImmutability = Check{ID: "AZ-BACKUP-IMMUTABLE", Service: Azure, Area: "Backups", Severity: "medium", Title: "Recovery Services vaults enable backup immutability", Problem: "Recovery Services vaults have backup immutability disabled",
		Why: "Without immutability, an administrator or compromised account can shorten retention periods or destroy backup data before expiry.",
		Fix: "In the Recovery Services vault, under Properties and Security settings, enable immutability (Unlocked first, then Locked once retention settings are verified).", Learn: "https://learn.microsoft.com/azure/backup/backup-azure-immutable-vault-concept"}
	backupVaultSoftDelete = Check{ID: "AZ-BACKUPVAULT-SOFTDELETE", Service: Azure, Area: "Backups", Severity: "high", Title: "Azure Backup vaults keep soft delete turned on", Problem: "Azure Backup vaults have soft delete turned off",
		Why: "If soft delete is off, an attacker with vault access can delete recovery points straight away and block ransomware recovery.",
		Fix: "In the Backup vault, under Properties and Security settings, turn on Soft Delete (or AlwaysOn).", Learn: "https://learn.microsoft.com/azure/backup/soft-delete-azure-backup"}
	backupVaultImmutability = Check{ID: "AZ-BACKUPVAULT-IMMUTABLE", Service: Azure, Area: "Backups", Severity: "medium", Title: "Azure Backup vaults enable backup immutability", Problem: "Azure Backup vaults have backup immutability disabled",
		Why: "Without immutability, an administrator or compromised account can shorten retention periods or destroy backup data before expiry.",
		Fix: "In the Backup vault, under Properties and Security settings, enable immutability (Unlocked first, then Locked once retention settings are verified).", Learn: "https://learn.microsoft.com/azure/backup/backup-azure-immutable-vault-concept"}

	sqlNetwork = Check{ID: "AZ-SQL-NETWORK", Service: Azure, Area: "Databases", Severity: "medium", Title: "SQL servers have no public address", Problem: "SQL servers have a public address",
		Why: "Only the firewall rules of the server are then between the internet and your data.",
		Fix: "Use a private endpoint. Then turn off public network access on the server, under Networking.", Learn: "https://learn.microsoft.com/azure/azure-sql/database/connectivity-settings"}
	sqlEntra = Check{ID: "AZ-SQL-ENTRA", Service: Azure, Area: "Databases", Severity: "medium", Title: "SQL servers only accept sign-ins from Entra ID", Problem: "SQL servers accept passwords",
		Why: "A SQL password has no MFA, and still works after somebody leaves.",
		Fix: "On the server, under Microsoft Entra ID, set an administrator. Then turn on support for only Microsoft Entra authentication.", Learn: "https://learn.microsoft.com/azure/azure-sql/database/authentication-azure-ad-only-authentication"}
	sqlTLS = Check{ID: "AZ-SQL-TLS", Service: Azure, Area: "Databases", Severity: "medium", Title: "SQL servers require TLS 1.2 or newer", Problem: "SQL servers allow older TLS versions or no minimum",
		Why: "Older versions of TLS have known weaknesses, and without a minimum version a client can downgrade the connection.",
		Fix: "On the SQL server, under Networking, set Minimum TLS version to TLS 1.2 or TLS 1.3.", Learn: "https://learn.microsoft.com/azure/azure-sql/database/connectivity-settings"}
	sqlOutbound = Check{ID: "AZ-SQL-OUTBOUND", Service: Azure, Area: "Databases", Severity: "medium", Title: "SQL servers restrict outbound network access", Problem: "SQL servers allow unrestricted outbound network access",
		Why: "Unrestricted outbound network access lets a compromised database query or exfiltrate data to arbitrary external destinations.",
		Fix: "On the SQL server, under Networking, enable outbound network restrictions and explicitly allow only approved FQDNs.", Learn: "https://learn.microsoft.com/azure/azure-sql/database/outbound-firewall-rule-overview"}
	sqlMINetwork = Check{ID: "AZ-SQLMI-NETWORK", Service: Azure, Area: "Databases", Severity: "high", Title: "SQL Managed Instances disable public data endpoints", Problem: "SQL Managed Instances expose a public data endpoint",
		Why: "A public data endpoint exposes managed database traffic directly to callers on the internet.",
		Fix: "Disable publicDataEndpointEnabled on the SQL Managed Instance and connect clients through your virtual network or private endpoint.", Learn: "https://learn.microsoft.com/azure/azure-sql/managed-instance/public-endpoint-overview"}
	sqlMIEntra = Check{ID: "AZ-SQLMI-ENTRA", Service: Azure, Area: "Databases", Severity: "medium", Title: "SQL Managed Instances only accept sign-ins from Entra ID", Problem: "SQL Managed Instances allow SQL password authentication",
		Why: "Local SQL passwords bypass Entra ID MFA, Conditional Access and central offboarding.",
		Fix: "Set a Microsoft Entra administrator on the SQL Managed Instance and enable azureADOnlyAuthentication.", Learn: "https://learn.microsoft.com/azure/azure-sql/database/authentication-azure-ad-only-authentication"}
	sqlMITLS = Check{ID: "AZ-SQLMI-TLS", Service: Azure, Area: "Databases", Severity: "medium", Title: "SQL Managed Instances require TLS 1.2 or newer", Problem: "SQL Managed Instances allow older TLS versions or no minimum",
		Why: "Older TLS versions have known weaknesses, and without a minimum version clients can downgrade connections.",
		Fix: "Set minimalTlsVersion to 1.2 or 1.3 on the SQL Managed Instance.", Learn: "https://learn.microsoft.com/azure/azure-sql/managed-instance/connectivity-architecture-overview"}
	ossDBNetwork = Check{ID: "AZ-OSSDB-NETWORK", Service: Azure, Area: "Databases", Severity: "medium", Title: "PostgreSQL and MySQL servers have no public address", Problem: "PostgreSQL or MySQL servers allow public network access",
		Why: "Only firewall rules stand between the internet and your database.",
		Fix: "Use private access or a private endpoint, then turn off public network access under Networking.", Learn: "https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-networking-private"}
	pgEntraOnly = Check{ID: "AZ-PG-ENTRA-ONLY", Service: Azure, Area: "Databases", Severity: "medium", Title: "PostgreSQL flexible servers only accept sign-ins from Entra ID", Problem: "PostgreSQL flexible servers allow password authentication",
		Why: "Local database passwords have no MFA and keep working until someone rotates them.",
		Fix: "Turn on Microsoft Entra authentication and turn off password authentication in authConfig on the PostgreSQL flexible server.", Learn: "https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-azure-ad-authentication"}
	cosmosNetwork = Check{ID: "AZ-COSMOS-NETWORK", Service: Azure, Area: "Databases", Severity: "medium", Title: "Cosmos DB accounts have no public address", Problem: "Cosmos DB accounts allow public network access",
		Why: "Any leaked key or broad firewall rule exposes the database from anywhere on the internet.",
		Fix: "In the Cosmos DB account, under Networking, disable public access or place it behind a network security perimeter with private endpoints.", Learn: "https://learn.microsoft.com/azure/cosmos-db/how-to-configure-private-endpoints"}
	cosmosKeys = Check{ID: "AZ-COSMOS-KEYS", Service: Azure, Area: "Databases", Severity: "medium", Title: "Cosmos DB accounts disable local master keys", Problem: "Cosmos DB accounts allow master key sign-in",
		Why: "Account keys give broad access with no MFA and keep working until they are rotated.",
		Fix: "Move applications to Entra ID roles, then set disableLocalAuth to true on the Cosmos DB account.", Learn: "https://learn.microsoft.com/azure/cosmos-db/how-to-setup-rbac"}
	redisSSL = Check{ID: "AZ-REDIS-SSL", Service: Azure, Area: "Databases", Severity: "high", Title: "Redis caches close the unencrypted port", Problem: "Redis caches leave unencrypted port 6379 open",
		Why: "Plain Redis connections send passwords and cached data without encryption.",
		Fix: "In the Redis cache, under Advanced settings, turn off non-SSL port access (enableNonSslPort = false) so clients use TLS on port 6380.", Learn: "https://learn.microsoft.com/azure/azure-cache-for-redis/cache-configure#advanced-settings"}
	redisTLS = Check{ID: "AZ-REDIS-TLS", Service: Azure, Area: "Databases", Severity: "medium", Title: "Redis caches require TLS 1.2 or newer", Problem: "Redis caches allow older TLS versions",
		Why: "Older TLS versions have known weaknesses that expose traffic in transit.",
		Fix: "In the Redis cache, under Advanced settings, set Minimum TLS version to 1.2.", Learn: "https://learn.microsoft.com/azure/azure-cache-for-redis/cache-remove-tls-10-11"}
	redisNetwork = Check{ID: "AZ-REDIS-NETWORK", Service: Azure, Area: "Databases", Severity: "medium", Title: "Redis caches have no public address", Problem: "Redis caches allow public network access",
		Why: "Any leaked access key reaches the cache from anywhere on the internet.",
		Fix: "Use a private endpoint, then disable public network access on the Redis cache.", Learn: "https://learn.microsoft.com/azure/azure-cache-for-redis/cache-private-link"}
	redisAuth = Check{ID: "AZ-REDIS-AUTH", Service: Azure, Area: "Databases", Severity: "medium", Title: "Redis caches disable access key authentication", Problem: "Redis caches allow shared access key authentication",
		Why: "Shared access keys do not expire automatically and cannot be scoped to individual Microsoft Entra identities.",
		Fix: "Enable Microsoft Entra authentication on the Redis cache and disable access key authentication.", Learn: "https://learn.microsoft.com/azure/azure-cache-for-redis/cache-azure-active-directory-for-authentication"}

	messagingAuth = Check{ID: "AZ-MESSAGING-AUTH", Service: Azure, Area: "Messaging", Severity: "medium", Title: "Service Bus and Event Hubs disable local SAS keys", Problem: "Service Bus or Event Hubs namespaces allow local SAS key authentication",
		Why: "Shared access keys bypass Entra ID sign-in, MFA and central role reviews until rotated.",
		Fix: "Move senders and receivers to Entra ID roles, then turn off local authentication (disableLocalAuth = true).", Learn: "https://learn.microsoft.com/azure/service-bus-messaging/disable-local-authentication"}
	messagingTLS = Check{ID: "AZ-MESSAGING-TLS", Service: Azure, Area: "Messaging", Severity: "medium", Title: "Service Bus and Event Hubs require TLS 1.2 or newer", Problem: "Service Bus or Event Hubs namespaces allow older TLS versions",
		Why: "Older versions of TLS have known weaknesses that expose messages and credentials in transit.",
		Fix: "Set Minimum TLS version to 1.2 or newer on the namespace.", Learn: "https://learn.microsoft.com/azure/service-bus-messaging/transport-layer-security-configure-minimum-version"}
	messagingNetwork = Check{ID: "AZ-MESSAGING-NETWORK", Service: Azure, Area: "Messaging", Severity: "medium", Title: "Service Bus and Event Hubs have no public address", Problem: "Service Bus or Event Hubs namespaces allow public network access",
		Why: "Public endpoints let anyone with a leaked key or token reach queues, topics or streams from the internet.",
		Fix: "Connect applications through private endpoints, then disable public network access on the namespace.", Learn: "https://learn.microsoft.com/azure/service-bus-messaging/private-link-service"}
	eventGridAuth = Check{ID: "AZ-EVENTGRID-AUTH", Service: Azure, Area: "Messaging", Severity: "medium", Title: "Event Grid topics and domains disable local access keys", Problem: "Event Grid topics or domains allow local access key authentication",
		Why: "Shared access keys bypass Entra ID sign-in, MFA and central role reviews until rotated.",
		Fix: "Move publishers to Entra ID roles or managed identities, then set disableLocalAuth to true on the Event Grid topic or domain.", Learn: "https://learn.microsoft.com/azure/event-grid/authenticate-with-access-keys-shared-access-signatures"}
	eventGridNetwork = Check{ID: "AZ-EVENTGRID-NETWORK", Service: Azure, Area: "Messaging", Severity: "medium", Title: "Event Grid topics and domains have no public address", Problem: "Event Grid topics or domains allow public network access",
		Why: "Public endpoints let anyone with a leaked key or token publish events from the internet.",
		Fix: "Use private endpoints on the Event Grid topic or domain, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/event-grid/configure-private-endpoints"}
	signalRAuth = Check{ID: "AZ-SIGNALR-AUTH", Service: Azure, Area: "Messaging", Severity: "medium", Title: "SignalR services disable local access keys", Problem: "SignalR services allow local access key authentication",
		Why: "Shared access keys bypass Entra ID sign-in, MFA and central role reviews until rotated.",
		Fix: "Move SignalR clients to Entra ID roles or managed identities, then set disableLocalAuth to true.", Learn: "https://learn.microsoft.com/azure/azure-signalr/howto-authorize-access-azure-active-directory"}
	signalRNetwork = Check{ID: "AZ-SIGNALR-NETWORK", Service: Azure, Area: "Messaging", Severity: "medium", Title: "SignalR services have no public address", Problem: "SignalR services allow public network access",
		Why: "Public SignalR endpoints let anyone with a leaked key or token reach real-time hubs from the internet.",
		Fix: "Use private endpoints on the SignalR service, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/azure-signalr/howto-private-endpoints"}
	webPubSubAuth = Check{ID: "AZ-WEBPUBSUB-AUTH", Service: Azure, Area: "Messaging", Severity: "medium", Title: "Web PubSub services disable local access keys", Problem: "Web PubSub services allow local access key authentication",
		Why: "Shared access keys bypass Entra ID sign-in, MFA and central role reviews until rotated.",
		Fix: "Move Web PubSub clients to Entra ID roles or managed identities, then set disableLocalAuth to true.", Learn: "https://learn.microsoft.com/azure/azure-web-pubsub/howto-authorize-access-azure-active-directory"}
	webPubSubNetwork = Check{ID: "AZ-WEBPUBSUB-NETWORK", Service: Azure, Area: "Messaging", Severity: "medium", Title: "Web PubSub services have no public address", Problem: "Web PubSub services allow public network access",
		Why: "Public Web PubSub endpoints expose real-time hubs to callers holding a leaked key or token from the internet.",
		Fix: "Use private endpoints on the Web PubSub service, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/azure-web-pubsub/howto-private-endpoints"}

	registryAnonymous = Check{ID: "AZ-REGISTRY-ANONYMOUS", Service: Azure, Area: "Containers", Severity: "high", Title: "Container images cannot be downloaded without signing in", Problem: "Anyone can download container images",
		Why: "Anyone can download your images, with the code and sometimes the passwords in them.",
		Fix: "Run: az acr update --name <registry> --anonymous-pull-enabled false", Learn: "https://learn.microsoft.com/azure/container-registry/anonymous-pull-access"}
	registryAdmin = Check{ID: "AZ-REGISTRY-ADMIN", Service: Azure, Area: "Containers", Severity: "medium", Title: "Container registries have no shared administrator", Problem: "Container registries have a shared administrator",
		Why: "Everybody shares one password, which can replace the images that you run.",
		Fix: "Give each person or app its own role. Then turn off Admin user, under Access keys.", Learn: "https://learn.microsoft.com/azure/container-registry/container-registry-authentication#admin-account"}
	registryNetwork = Check{ID: "AZ-REGISTRY-NETWORK", Service: Azure, Area: "Containers", Severity: "medium", Title: "Container registries have no public address", Problem: "Container registries allow public network access",
		Why: "A leaked token or credential reaches private container images from anywhere on the internet.",
		Fix: "Use private endpoints on the container registry, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/container-registry/container-registry-private-link"}
	aksRBAC = Check{ID: "AZ-AKS-RBAC", Service: Azure, Area: "Containers", Severity: "high", Title: "AKS clusters turn on Kubernetes RBAC", Problem: "AKS clusters have Kubernetes RBAC turned off",
		Why: "Without role-based access control, access inside the cluster cannot be limited to the roles each team needs.",
		Fix: "Recreate the cluster with Kubernetes RBAC enabled and assign least-privilege cluster roles.", Learn: "https://learn.microsoft.com/azure/aks/manage-azure-rbac"}
	aksLocalAccounts = Check{ID: "AZ-AKS-LOCAL-ACCOUNTS", Service: Azure, Area: "Containers", Severity: "medium", Title: "AKS clusters disable local admin accounts", Problem: "AKS clusters leave local cluster admin accounts enabled",
		Why: "Static admin kubeconfigs bypass Entra ID sign-in, MFA and central offboarding.",
		Fix: "Enable Entra ID integration on the cluster and set disableLocalAccounts to true.", Learn: "https://learn.microsoft.com/azure/aks/manage-local-accounts-managed-azure-ad"}
	aksAPIAccess = Check{ID: "AZ-AKS-API-ACCESS", Service: Azure, Area: "Containers", Severity: "high", Title: "AKS API servers are private or IP-restricted", Problem: "AKS API servers are open to the internet",
		Why: "An unrestricted Kubernetes API server lets anyone probe cluster authentication from anywhere.",
		Fix: "Use a private AKS cluster, or limit apiServerAccessProfile.authorizedIPRanges to your trusted office or VPN addresses.", Learn: "https://learn.microsoft.com/azure/aks/api-server-authorized-ip-ranges"}
	containerAppHTTPS = Check{ID: "AZ-CONTAINERAPP-HTTPS", Service: Azure, Area: "Containers", Severity: "medium", Title: "Container Apps reject plain HTTP traffic", Problem: "Container Apps allow plain HTTP ingress",
		Why: "Without forced HTTPS, traffic to the container app can be read or altered in transit.",
		Fix: "In the container app ingress settings, turn off Allow insecure connections (allowInsecure = false).", Learn: "https://learn.microsoft.com/azure/container-apps/ingress-overview"}

	webHTTPS = Check{ID: "AZ-WEB-HTTPS", Service: Azure, Area: "Web apps", Severity: "medium", Title: "Web apps only accept encrypted connections", Problem: "Web apps accept connections without encryption",
		Why: "Without encryption, anybody between the two ends can read passwords and take over sessions.",
		Fix: "In the app, under Configuration or TLS/SSL settings, turn on HTTPS Only.", Learn: "https://learn.microsoft.com/azure/app-service/configure-ssl-bindings#enforce-https"}
	webTLS = Check{ID: "AZ-WEB-TLS", Service: Azure, Area: "Web apps", Severity: "medium", Title: "Web apps require TLS 1.2 or newer", Problem: "Web apps allow older TLS versions",
		Why: "Older versions of TLS have known weaknesses that expose sessions and data sent to the app.",
		Fix: "In the app, under Configuration or TLS/SSL settings, set Minimum Inbound TLS Version to 1.2 or 1.3.", Learn: "https://learn.microsoft.com/azure/app-service/configure-ssl-bindings"}
	webFTPS = Check{ID: "AZ-WEB-FTPS", Service: Azure, Area: "Web apps", Severity: "medium", Title: "Web apps do not allow unencrypted FTP", Problem: "Web apps allow unencrypted FTP",
		Why: "Plain FTP sends sign-in details and application files without encryption, so anyone between the two ends can read or change them.",
		Fix: "In the app, under Configuration, General settings, set FTP state to FTPS Only or Disabled.", Learn: "https://learn.microsoft.com/azure/app-service/deploy-ftp"}
	webRemoteDebug = Check{ID: "AZ-WEB-REMOTE-DEBUG", Service: Azure, Area: "Web apps", Severity: "high", Title: "Web apps turn off remote debugging", Problem: "Web apps have remote debugging turned on",
		Why: "Remote debugging exposes extra debugging endpoints on a running app, which can let an attacker inspect memory, secrets or requests.",
		Fix: "In the app, under Configuration, General settings, turn off Remote debugging.", Learn: "https://learn.microsoft.com/azure/app-service/troubleshoot-dotnet-visual-studio"}
	webBasicAuth = Check{ID: "AZ-WEB-BASIC-AUTH", Service: Azure, Area: "Web apps", Severity: "high", Title: "Web apps disable FTP and SCM basic publishing credentials", Problem: "Web apps allow FTP or SCM basic publishing credentials",
		Why: "Static FTP and Kudu publishing passwords bypass Microsoft Entra ID MFA, Conditional Access and central role reviews.",
		Fix: "Disable basicPublishingCredentialsPolicies for both ftp and scm on the web app and deploy with Microsoft Entra ID or workload identity federation.", Learn: "https://learn.microsoft.com/azure/app-service/configure-basic-auth-disable"}
	webCORS = Check{ID: "AZ-WEB-CORS", Service: Azure, Area: "Web apps", Severity: "high", Title: "Web apps do not allow wildcard CORS origins", Problem: "Web apps allow wildcard (*) CORS origins",
		Why: "Allowing any origin to make cross-origin requests lets untrusted websites read API responses, and pairing wildcard CORS with credentials widens session theft risk.",
		Fix: "Replace '*' in App Service CORS allowedOrigins with explicit trusted origins, and disable supportCredentials unless strictly required.", Learn: "https://learn.microsoft.com/azure/app-service/app-service-web-tutorial-rest-api"}

	automationAuth = Check{ID: "AZ-AUTOMATION-AUTH", Service: Azure, Area: "Automation", Severity: "medium", Title: "Automation accounts disable local authentication", Problem: "Automation accounts allow local key authentication",
		Why: "Shared access keys and webhook URLs bypass Entra ID sign-in, MFA and central role reviews.",
		Fix: "Move runbook triggers and agents to managed identities or Entra ID roles, then set disableLocalAuth to true.", Learn: "https://learn.microsoft.com/azure/automation/automation-security-overview"}
	automationNetwork = Check{ID: "AZ-AUTOMATION-NETWORK", Service: Azure, Area: "Automation", Severity: "medium", Title: "Automation accounts have no public address", Problem: "Automation accounts allow public network access",
		Why: "Exposing non-ARM endpoints lets attackers probe webhooks and agents from anywhere on the internet.",
		Fix: "Use private endpoints with Azure Private Link, then set publicNetworkAccess to false on the Automation account.", Learn: "https://learn.microsoft.com/azure/automation/how-to/private-link-security"}

	aiAuth = Check{ID: "AZ-AI-AUTH", Service: Azure, Area: "AI services", Severity: "medium", Title: "AI services accounts disable local API keys", Problem: "AI services accounts allow local API key authentication",
		Why: "Static API keys bypass Entra ID sign-in, MFA and central role reviews until rotated.",
		Fix: "Move applications to Entra ID roles or managed identities, then set disableLocalAuth to true on the account.", Learn: "https://learn.microsoft.com/azure/ai-services/authentication"}
	aiNetwork = Check{ID: "AZ-AI-NETWORK", Service: Azure, Area: "AI services", Severity: "medium", Title: "AI services accounts only answer the networks that need them", Problem: "AI services accounts allow unrestricted public network access",
		Why: "Any leaked key or broad access rule lets callers reach AI models and data from anywhere on the internet.",
		Fix: "In the AI services account, under Networking, choose selected networks or private endpoints.", Learn: "https://learn.microsoft.com/azure/ai-services/cognitive-services-virtual-networks"}
	aiOutbound = Check{ID: "AZ-AI-OUTBOUND", Service: Azure, Area: "AI services", Severity: "medium", Title: "AI services accounts restrict outbound network access", Problem: "AI services accounts allow unrestricted outbound network access",
		Why: "Without restrictOutboundNetworkAccess enabled and an approved FQDN list, a compromised workflow or prompt injection can direct the service to reach arbitrary external hosts.",
		Fix: "Enable restrictOutboundNetworkAccess on the AI services account and list only approved external hosts in allowedFqdnList.", Learn: "https://learn.microsoft.com/azure/ai-services/cognitive-services-data-loss-prevention"}
	searchAuth = Check{ID: "AZ-SEARCH-AUTH", Service: Azure, Area: "AI services", Severity: "medium", Title: "AI Search services disable local API keys", Problem: "AI Search services allow local API key authentication",
		Why: "Admin and query API keys bypass Entra ID sign-in, MFA and central role reviews until rotated.",
		Fix: "Move callers to Entra ID roles or managed identities, then set disableLocalAuth to true on the AI Search service.", Learn: "https://learn.microsoft.com/azure/search/search-security-enable-roles"}
	searchNetwork = Check{ID: "AZ-SEARCH-NETWORK", Service: Azure, Area: "AI services", Severity: "medium", Title: "AI Search services have no public address", Problem: "AI Search services allow public network access",
		Why: "Public endpoints expose search indexes and data to anyone holding a leaked key or token.",
		Fix: "Use private endpoints on the AI Search service, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/search/service-create-private-endpoint"}
	amlNetwork = Check{ID: "AZ-AML-NETWORK", Service: Azure, Area: "AI services", Severity: "medium", Title: "Machine Learning workspaces have no public address", Problem: "Machine Learning workspaces allow public network access",
		Why: "Public workspace endpoints expose notebooks, models and training metadata to callers from anywhere on the internet.",
		Fix: "Use private endpoints on the Machine Learning workspace, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/machine-learning/how-to-configure-private-link"}
	amlManagedNet = Check{ID: "AZ-AML-MANAGED-NET", Service: Azure, Area: "AI services", Severity: "medium", Title: "Machine Learning workspaces restrict managed network outbound access", Problem: "Machine Learning workspaces do not restrict managed network outbound access to approved destinations",
		Why: "Allowing unrestricted outbound internet access from managed compute lets compromised training jobs exfiltrate data or reach untrusted hosts.",
		Fix: "Set managedNetwork.isolationMode to AllowOnlyApprovedOutbound on the Machine Learning workspace and define explicit outbound rules.", Learn: "https://learn.microsoft.com/azure/machine-learning/how-to-managed-network"}

	adfNetwork = Check{ID: "AZ-ADF-NETWORK", Service: Azure, Area: "Data", Severity: "medium", Title: "Data Factories have no public address", Problem: "Data Factories allow public network access",
		Why: "Public endpoints increase the attack surface around data pipelines and linked services.",
		Fix: "Use managed private endpoints on the Data Factory, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/data-factory/data-factory-private-link"}
	synapseNetwork = Check{ID: "AZ-SYNAPSE-NETWORK", Service: Azure, Area: "Data", Severity: "medium", Title: "Synapse workspaces have no public address", Problem: "Synapse workspaces allow public network access",
		Why: "Public endpoints expose analytics warehouses, pipelines and notebooks to callers from the internet.",
		Fix: "Use private endpoints with managed virtual networks on the Synapse workspace, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/synapse-analytics/security/how-to-connect-to-workspace-with-private-links"}
	synapseEntra = Check{ID: "AZ-SYNAPSE-ENTRA", Service: Azure, Area: "Data", Severity: "medium", Title: "Synapse workspaces only accept sign-ins from Entra ID", Problem: "Synapse workspaces allow local SQL authentication",
		Why: "Local SQL passwords bypass Entra ID MFA, Conditional Access and central access reviews.",
		Fix: "Enable Microsoft Entra-only authentication on the Synapse workspace.", Learn: "https://learn.microsoft.com/azure/synapse-analytics/sql/active-directory-authentication"}
	synapseExfiltration = Check{ID: "AZ-SYNAPSE-EXFILTRATION", Service: Azure, Area: "Data", Severity: "high", Title: "Synapse workspaces enable managed virtual network data exfiltration protection", Problem: "Synapse workspaces do not enable data exfiltration protection",
		Why: "Without data exfiltration protection enabled, outbound traffic from the Synapse managed virtual network can target unapproved tenants and external destinations.",
		Fix: "Recreate the Synapse workspace with a managed virtual network and managedVirtualNetworkSettings.preventDataExfiltration set to true, and restrict allowedAadTenantIdsForLinking to approved tenants.", Learn: "https://learn.microsoft.com/azure/synapse-analytics/security/how-to-data-exfiltration-protection"}
	databricksNPIP = Check{ID: "AZ-DATABRICKS-NPIP", Service: Azure, Area: "Data", Severity: "medium", Title: "Databricks workspaces use secure cluster connectivity", Problem: "Databricks workspaces assign public IP addresses to compute clusters",
		Why: "Public IP addresses on cluster nodes expand the external attack surface and bypass private egress controls.",
		Fix: "Enable secure cluster connectivity (enableNoPublicIp set to true) on the Databricks workspace.", Learn: "https://learn.microsoft.com/azure/databricks/security/network/classic/secure-cluster-connectivity"}
	databricksNetwork = Check{ID: "AZ-DATABRICKS-NETWORK", Service: Azure, Area: "Data", Severity: "medium", Title: "Databricks workspaces have no public address", Problem: "Databricks workspaces allow public network access",
		Why: "Public workspace endpoints expose notebooks, jobs and data APIs to callers from the internet.",
		Fix: "Use private endpoints on the Databricks workspace, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/databricks/security/network/classic/private-link"}
	kustoEncryption = Check{ID: "AZ-KUSTO-ENCRYPTION", Service: Azure, Area: "Data", Severity: "medium", Title: "Data Explorer clusters enable disk encryption", Problem: "Data Explorer clusters do not encrypt attached storage disks",
		Why: "Unencrypted cache disks leave sensitive telemetry and analytics data exposed on underlying cluster storage.",
		Fix: "Set enableDiskEncryption to true on the Azure Data Explorer cluster.", Learn: "https://learn.microsoft.com/azure/data-explorer/cluster-encryption-at-rest"}
	kustoNetwork = Check{ID: "AZ-KUSTO-NETWORK", Service: Azure, Area: "Data", Severity: "medium", Title: "Data Explorer clusters have no public address", Problem: "Data Explorer clusters allow public network access",
		Why: "Public cluster endpoints expose query and ingestion APIs to callers from anywhere on the internet.",
		Fix: "Connect clients through private endpoints on the Azure Data Explorer cluster, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/data-explorer/security-network-private-endpoint"}
	kustoOutbound = Check{ID: "AZ-KUSTO-OUTBOUND", Service: Azure, Area: "Data", Severity: "medium", Title: "Data Explorer clusters restrict outbound network access", Problem: "Data Explorer clusters allow unrestricted outbound network access",
		Why: "Unrestricted egress lets compromised queries or external table plugins send analytics data to arbitrary external hosts.",
		Fix: "Set restrictOutboundNetworkAccess to Enabled on the Azure Data Explorer cluster and allow only required outbound destinations.", Learn: "https://learn.microsoft.com/azure/data-explorer/restrict-outbound-network-access"}
	purviewNetwork = Check{ID: "AZ-PURVIEW-NETWORK", Service: Azure, Area: "Data", Severity: "medium", Title: "Purview accounts and managed resources have no public address", Problem: "Purview accounts or managed resources allow public network access",
		Why: "Public Purview endpoints and managed storage or Event Hubs expose data governance metadata and ingestion paths to the internet.",
		Fix: "Use private endpoints for the Purview account and its managed resources, then set publicNetworkAccess and managedResourcesPublicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/purview/catalog-private-link"}

	logsRetention = Check{ID: "AZ-LOGS-RETENTION", Service: Azure, Area: "Monitoring", Severity: "medium", Title: "Log Analytics workspaces retain logs for at least 90 days", Problem: "Log Analytics workspaces retain logs for less than 90 days",
		Why: "Security investigations often uncover intrusions weeks or months after initial access, so shorter retention leaves blind spots.",
		Fix: "Set retentionInDays to at least 90 days on the Log Analytics workspace (or archive longer-term copies to immutable storage).", Learn: "https://learn.microsoft.com/azure/azure-monitor/logs/data-retention-configure"}
	logsAuth = Check{ID: "AZ-LOGS-AUTH", Service: Azure, Area: "Monitoring", Severity: "medium", Title: "Log Analytics workspaces disable local authentication", Problem: "Log Analytics workspaces allow local key authentication",
		Why: "Shared workspace keys bypass Entra ID sign-in, MFA and role-based access control until rotated.",
		Fix: "Move ingestion and query clients to Entra ID authentication, then set features.disableLocalAuth to true on the workspace.", Learn: "https://learn.microsoft.com/azure/azure-monitor/logs/azure-ad-authentication"}
	grafanaNetwork = Check{ID: "AZ-GRAFANA-NETWORK", Service: Azure, Area: "Monitoring", Severity: "medium", Title: "Managed Grafana workspaces have no public address", Problem: "Managed Grafana workspaces allow public network access",
		Why: "Public Grafana workspaces expose operational dashboards and login endpoints to the internet.",
		Fix: "Use private endpoints on the Managed Grafana workspace, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/managed-grafana/how-to-connect-privately"}
	grafanaAPIKey = Check{ID: "AZ-GRAFANA-APIKEY", Service: Azure, Area: "Monitoring", Severity: "medium", Title: "Managed Grafana workspaces disable API keys", Problem: "Managed Grafana workspaces allow static API keys",
		Why: "Static Grafana API keys bypass Entra ID MFA and Conditional Access until manually revoked.",
		Fix: "Move Grafana automation to Entra ID service principals or managed identities, then set apiKey to Disabled.", Learn: "https://learn.microsoft.com/azure/managed-grafana/how-to-api-key"}

	iotHubAuth = Check{ID: "AZ-IOTHUB-AUTH", Service: Azure, Area: "IoT", Severity: "medium", Title: "IoT hubs disable local SAS key authentication", Problem: "IoT hubs allow local SAS key authentication",
		Why: "Hub-level shared access keys bypass Entra ID sign-in, MFA and central role reviews until rotated.",
		Fix: "Move service callers to Entra ID roles or managed identities, then set disableLocalAuth to true on the IoT hub.", Learn: "https://learn.microsoft.com/azure/iot-hub/iot-hub-dev-guide-azure-ad-rbac"}
	iotHubTLS = Check{ID: "AZ-IOTHUB-TLS", Service: Azure, Area: "IoT", Severity: "medium", Title: "IoT hubs require TLS 1.2 or newer", Problem: "IoT hubs allow older TLS versions",
		Why: "TLS 1.0 and 1.1 have known weaknesses and allow outdated encryption for device and service traffic.",
		Fix: "Set minTlsVersion to 1.2 on the IoT hub.", Learn: "https://learn.microsoft.com/azure/iot-hub/iot-hub-tls-support"}
	iotHubNetwork = Check{ID: "AZ-IOTHUB-NETWORK", Service: Azure, Area: "IoT", Severity: "medium", Title: "IoT hubs have no public address", Problem: "IoT hubs allow public network access",
		Why: "Public endpoints expose device and registry management APIs to callers from anywhere on the internet.",
		Fix: "Connect devices and services through private endpoints on the IoT hub, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/iot-hub/iot-hub-private-endpoint"}

	fewOwners = Check{ID: "AZ-ACCESS-OWNERS", Service: Azure, Area: "Access", Severity: "high", Title: "No more than three owners for each subscription", Problem: "Subscriptions have more than three owners",
		Why: "An owner can delete everything and let others in. Each one is another account to phish.",
		Fix: "Give people the role that they need. Use Privileged Identity Management for the few who are owners now and then.", Learn: "https://learn.microsoft.com/azure/role-based-access-control/best-practices"}
	ownerApps = Check{ID: "AZ-ACCESS-APPS", Service: Azure, Area: "Access", Severity: "high", Title: "No app is an owner of a subscription", Problem: "An app is an owner of a subscription",
		Why: "Whoever finds the secret of the app owns the subscription. An app has no MFA.",
		Fix: "Give the app a smaller role, for only the resource groups that it needs.", Learn: "https://learn.microsoft.com/azure/role-based-access-control/best-practices"}

	avdNetwork = Check{ID: "AZ-AVD-NETWORK", Service: Azure, Area: "Compute", Severity: "medium", Title: "Azure Virtual Desktop host pools have no public address", Problem: "Azure Virtual Desktop host pools allow public network access",
		Why: "Public access exposes Virtual Desktop host pool feeds and session host registration endpoints to the internet.",
		Fix: "Connect Azure Virtual Desktop host pools through Azure Private Link, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/virtual-desktop/private-link-overview"}
	avdWorkspaceNetwork = Check{ID: "AZ-AVD-WORKSPACE-NETWORK", Service: Azure, Area: "Compute", Severity: "medium", Title: "Azure Virtual Desktop workspaces have no public address", Problem: "Azure Virtual Desktop workspaces allow public network access",
		Why: "Public access exposes Virtual Desktop workspace discovery feeds directly to the internet.",
		Fix: "Connect Azure Virtual Desktop workspaces through Azure Private Link, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/virtual-desktop/private-link-overview"}
	mhsmPurge = Check{ID: "AZ-MHSM-PURGE", Service: Azure, Area: "Secrets", Severity: "high", Title: "Managed HSMs turn on purge protection", Problem: "Managed HSMs can be wiped permanently right away",
		Why: "Without purge protection, an attacker with admin access can permanently destroy cryptographic keys right away.",
		Fix: "Turn on purge protection on the Managed HSM. Once enabled it cannot be reversed.", Learn: "https://learn.microsoft.com/azure/key-vault/managed-hsm/recovery"}
	mhsmNetwork = Check{ID: "AZ-MHSM-NETWORK", Service: Azure, Area: "Secrets", Severity: "high", Title: "Managed HSMs only answer the networks that need them", Problem: "Managed HSMs accept connections from everywhere",
		Why: "Cryptographic hardware modules should not accept administrative or key operations from the public internet.",
		Fix: "Disable public network access and use private endpoints, or set networkAcls.defaultAction to Deny with trusted networks.", Learn: "https://learn.microsoft.com/azure/key-vault/managed-hsm/private-link"}
	webScmTLS = Check{ID: "AZ-WEB-SCM-TLS", Service: Azure, Area: "Web apps", Severity: "medium", Title: "Web app SCM endpoints require TLS 1.2 or newer", Problem: "Web app SCM endpoints allow older TLS versions",
		Why: "TLS 1.0 and 1.1 on the Kudu deployment endpoint weaken encryption for code pushes and administrative diagnostics.",
		Fix: "Set siteConfig.scmMinTlsVersion to 1.2 or newer on the web app.", Learn: "https://learn.microsoft.com/azure/app-service/configure-ssl-bindings#enforce-tls-versions"}
	redisEntTLS = Check{ID: "AZ-REDISENT-TLS", Service: Azure, Area: "Databases", Severity: "medium", Title: "Redis Enterprise clusters require TLS 1.2 or newer", Problem: "Redis Enterprise clusters allow older TLS versions",
		Why: "TLS 1.0 and 1.1 have known weaknesses and allow outdated encryption for cached application data.",
		Fix: "Set minimumTlsVersion to 1.2 on the Redis Enterprise cluster.", Learn: "https://learn.microsoft.com/azure/azure-cache-for-redis/cache-remove-tls-10-11"}
	redisEntNetwork = Check{ID: "AZ-REDISENT-NETWORK", Service: Azure, Area: "Databases", Severity: "medium", Title: "Redis Enterprise clusters have no public address", Problem: "Redis Enterprise clusters allow public network access",
		Why: "Caches hold session tokens and application data and should not be directly reachable from the public internet.",
		Fix: "Connect Redis Enterprise clusters through private endpoints, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/azure-cache-for-redis/cache-private-link"}
	relayNetwork = Check{ID: "AZ-RELAY-NETWORK", Service: Azure, Area: "Messaging", Severity: "medium", Title: "Azure Relay namespaces have no public address", Problem: "Azure Relay namespaces allow public network access",
		Why: "Public Azure Relay endpoints expose hybrid connection and WCF relay listeners directly to the internet.",
		Fix: "Use private endpoints on the Azure Relay namespace, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/azure-relay/private-link-service"}
	appInsightsAuth = Check{ID: "AZ-APPINSIGHTS-AUTH", Service: Azure, Area: "Monitoring", Severity: "medium", Title: "Application Insights components disable local authentication", Problem: "Application Insights components allow local key authentication",
		Why: "Shared instrumentation keys allow anyone with the key to inject spoofed telemetry without Entra ID authentication.",
		Fix: "Migrate telemetry senders to Entra ID authentication and set DisableLocalAuth to true on the Application Insights component.", Learn: "https://learn.microsoft.com/azure/azure-monitor/app/azure-ad-authentication"}
	appInsightsQueryNetwork = Check{ID: "AZ-APPINSIGHTS-QUERY-NETWORK", Service: Azure, Area: "Monitoring", Severity: "medium", Title: "Application Insights components block public query access", Problem: "Application Insights components allow public query access",
		Why: "Public query endpoints let authorised callers read application traces, exceptions and request telemetry from unmanaged networks.",
		Fix: "Route queries through Azure Monitor Private Link Scope, then set publicNetworkAccessForQuery to Disabled.", Learn: "https://learn.microsoft.com/azure/azure-monitor/logs/private-link-security"}
	containerAppEnvNetwork = Check{ID: "AZ-CONTAINERAPP-ENV-NETWORK", Service: Azure, Area: "Containers", Severity: "medium", Title: "Container Apps environments have no public address", Problem: "Container Apps environments allow public network access",
		Why: "Public access on the managed environment exposes ingress and environment endpoints directly to the internet.",
		Fix: "Integrate the Container Apps environment with a private virtual network and set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/container-apps/networking"}
	botAuth = Check{ID: "AZ-BOT-AUTH", Service: Azure, Area: "AI services", Severity: "medium", Title: "Azure Bot services disable local authentication", Problem: "Azure Bot services allow local key authentication",
		Why: "Local subscription keys and Direct Line secrets bypass Entra ID sign-in and central role reviews until rotated.",
		Fix: "Use managed identities or Entra ID authentication for bot integrations, then set disableLocalAuth to true on the Bot service.", Learn: "https://learn.microsoft.com/azure/bot-service/bot-service-manage-security"}
	botNetwork = Check{ID: "AZ-BOT-NETWORK", Service: Azure, Area: "AI services", Severity: "medium", Title: "Azure Bot services have no public address", Problem: "Azure Bot services allow public network access",
		Why: "Public endpoints expose bot messaging and management endpoints to callers from anywhere on the internet.",
		Fix: "Use private endpoints with Azure Private Link on the Bot service, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/bot-service/bot-service-resources-private-link"}
	eventGridNSNetwork = Check{ID: "AZ-EVENTGRID-NS-NETWORK", Service: Azure, Area: "Messaging", Severity: "medium", Title: "Event Grid namespaces have no public address", Problem: "Event Grid namespaces allow public network access",
		Why: "Public Event Grid namespace endpoints expose MQTT brokers and pull-delivery event topics to the internet.",
		Fix: "Connect publishers and subscribers over private endpoints, then set publicNetworkAccess to Disabled on the Event Grid namespace.", Learn: "https://learn.microsoft.com/azure/event-grid/configure-private-endpoints"}
	vmssEncryptionAtHost = Check{ID: "AZ-VMSS-HOST-ENCRYPTION", Service: Azure, Area: "Compute", Severity: "medium", Title: "Virtual machine scale sets turn on encryption at host", Problem: "Virtual machine scale sets do not enable encryption at host",
		Why: "Without encryption at host, temporary disks and disk caches on scale set instances are not encrypted end to end on the host.",
		Fix: "Enable encryptionAtHost in virtualMachineProfile.securityProfile on the virtual machine scale set.", Learn: "https://learn.microsoft.com/azure/virtual-machines/disks-enable-host-based-encryption-portal"}
	vmssTrustedLaunch = Check{ID: "AZ-VMSS-TRUSTED-LAUNCH", Service: Azure, Area: "Compute", Severity: "medium", Title: "Virtual machine scale sets use Trusted Launch with Secure Boot and vTPM", Problem: "Virtual machine scale sets do not enforce Trusted Launch, Secure Boot and vTPM",
		Why: "Scale set instances without Trusted Launch, Secure Boot and vTPM are more exposed to bootkits and unsigned kernel tampering.",
		Fix: "Deploy Generation 2 scale sets with securityType set to TrustedLaunch (or ConfidentialVM) and both secureBootEnabled and vTpmEnabled enabled.", Learn: "https://learn.microsoft.com/azure/virtual-machines/trusted-launch"}
	storageOAuthDefault = Check{ID: "AZ-STORAGE-OAUTH", Service: Azure, Area: "Storage", Severity: "medium", Title: "Storage accounts default to Entra ID authorisation", Problem: "Storage accounts default to shared key authorisation in the Azure portal",
		Why: "Defaulting portal and tooling access to shared keys encourages use of static keys instead of audited Entra ID roles.",
		Fix: "Set defaultToOAuthAuthentication to true on the storage account so the Azure portal defaults to Microsoft Entra ID authorisation.", Learn: "https://learn.microsoft.com/azure/storage/blobs/authorize-data-operations-portal"}
	storageCopyScope = Check{ID: "AZ-STORAGE-COPY-SCOPE", Service: Azure, Area: "Storage", Severity: "medium", Title: "Storage accounts restrict copy operations to the same tenant or Private Link", Problem: "Storage accounts allow copy operations from any external storage account",
		Why: "Leaving allowedCopyScope unset permits cross-tenant copy operations from or to arbitrary Azure storage accounts outside your boundary.",
		Fix: "Set allowedCopyScope to AAD (same Microsoft Entra tenant) or PrivateLink on the storage account.", Learn: "https://learn.microsoft.com/azure/storage/common/security-restrict-copy-operations"}
	staticWebNetwork = Check{ID: "AZ-STATICWEB-NETWORK", Service: Azure, Area: "Web apps", Severity: "medium", Title: "Static Web Apps have no public address", Problem: "Static Web Apps allow public network access",
		Why: "Internal portals hosted on Static Web Apps remain reachable from the public internet unless public network access is disabled.",
		Fix: "Connect private Static Web Apps through Azure Private Link, then set publicNetworkAccess to Disabled.", Learn: "https://learn.microsoft.com/azure/static-web-apps/private-endpoint"}
	cosmosTLS = Check{ID: "AZ-COSMOS-TLS", Service: Azure, Area: "Databases", Severity: "medium", Title: "Cosmos DB accounts require TLS 1.2 or newer", Problem: "Cosmos DB accounts allow older TLS versions",
		Why: "TLS 1.0 and 1.1 have known weaknesses and allow outdated encryption for database connections.",
		Fix: "Set minimalTlsVersion to Tls12 on the Cosmos DB account.", Learn: "https://learn.microsoft.com/azure/cosmos-db/how-to-setup-tls-12"}
	cosmosMetadataWrite = Check{ID: "AZ-COSMOS-META-WRITE", Service: Azure, Area: "Databases", Severity: "high", Title: "Cosmos DB accounts block key-based metadata changes", Problem: "Cosmos DB accounts allow account keys to modify databases and containers",
		Why: "If a data-plane key is leaked, an attacker can alter or delete Cosmos DB databases, containers and throughput settings outside Azure RBAC.",
		Fix: "Set disableKeyBasedMetadataWriteAccess to true on the Cosmos DB account so metadata changes require Azure RBAC.", Learn: "https://learn.microsoft.com/azure/cosmos-db/role-based-access-control#prevent-changes-from-sdk"}
	cosmosContinuousBackup = Check{ID: "AZ-COSMOS-CONTINUOUS-BACKUP", Service: Azure, Area: "Databases", Severity: "medium", Title: "Cosmos DB accounts enable continuous point-in-time backup", Problem: "Cosmos DB accounts use periodic backups instead of continuous point-in-time backup",
		Why: "Periodic backups leave wider recovery point gaps and do not allow instant restoration to any second during retention after accidental deletion or ransomware.",
		Fix: "Migrate the Cosmos DB account backup policy (backupPolicy.type) from Periodic to Continuous.", Learn: "https://learn.microsoft.com/azure/cosmos-db/continuous-backup-restore-introduction"}
	aksNetworkPolicy = Check{ID: "AZ-AKS-NET-POLICY", Service: Azure, Area: "Containers", Severity: "medium", Title: "AKS clusters enable a Kubernetes network policy plugin", Problem: "AKS clusters do not enforce pod-to-pod network policies",
		Why: "Without a network policy plugin, any compromised pod in the cluster can talk freely to every other pod and service.",
		Fix: "Configure the AKS cluster with an Azure, Calico or Cilium network policy plugin (networkProfile.networkPolicy).", Learn: "https://learn.microsoft.com/azure/aks/use-network-policies"}
	aksAzurePolicy = Check{ID: "AZ-AKS-AZURE-POLICY", Service: Azure, Area: "Containers", Severity: "medium", Title: "AKS clusters enable the Azure Policy add-on", Problem: "AKS clusters do not run the Azure Policy add-on",
		Why: "Without the Azure Policy add-on, workloads that run as privileged containers or break cluster security guardrails are not audited or blocked at admission.",
		Fix: "Enable the Azure Policy add-on (addonProfiles.azurepolicy.enabled set to true) on the AKS cluster.", Learn: "https://learn.microsoft.com/azure/governance/policy/concepts/policy-for-kubernetes"}
	acsAuth = Check{ID: "AZ-ACS-AUTH", Service: Azure, Area: "Messaging", Severity: "medium", Title: "Azure Communication Services disable local key authentication", Problem: "Azure Communication Services allow local key authentication",
		Why: "Connection strings and access keys bypass Entra ID sign-in, MFA and central role reviews until rotated.",
		Fix: "Migrate callers to managed identities or Entra ID roles, then set disableLocalAuth to true on the Communication Services resource.", Learn: "https://learn.microsoft.com/azure/communication-services/concepts/authentication"}
	mapsAuth = Check{ID: "AZ-MAPS-AUTH", Service: Azure, Area: "Data", Severity: "medium", Title: "Azure Maps accounts disable local key authentication", Problem: "Azure Maps accounts allow shared key or SAS authentication",
		Why: "Static subscription keys and SAS tokens bypass Entra ID authentication and central access reviews.",
		Fix: "Move applications to Microsoft Entra ID authentication, then set disableLocalAuth to true on the Azure Maps account.", Learn: "https://learn.microsoft.com/azure/azure-maps/azure-maps-authentication"}
	storageSFTP = Check{ID: "AZ-STORAGE-SFTP", Service: Azure, Area: "Storage", Severity: "medium", Title: "Storage accounts disable SFTP and local user accounts", Problem: "Storage accounts allow SFTP or local user sign-in",
		Why: "Storage SFTP and local users authenticate with static passwords or SSH keys outside Microsoft Entra ID and Conditional Access.",
		Fix: "In the storage account, under Settings, SFTP, turn off SFTP and local users, and use Microsoft Entra ID with SAS-free access instead.", Learn: "https://learn.microsoft.com/azure/storage/blobs/secure-file-transfer-protocol-support"}
	pgMySQLBackup = Check{ID: "AZ-PGMYSQL-BACKUP", Service: Azure, Area: "Backups", Severity: "medium", Title: "PostgreSQL and MySQL servers retain backups for at least 14 days", Problem: "PostgreSQL or MySQL servers keep backups for fewer than 14 days",
		Why: "Short backup retention leaves too little time to spot silent corruption or ransomware before clean recovery points expire.",
		Fix: "In the PostgreSQL or MySQL flexible server, under Settings, Backup and restore, increase backup retention to at least 14 days.", Learn: "https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-backup-restore"}
	ossDBGeoBackup = Check{ID: "AZ-OSSDB-GEO-BACKUP", Service: Azure, Area: "Backups", Severity: "medium", Title: "PostgreSQL and MySQL servers enable geo-redundant backups", Problem: "PostgreSQL or MySQL servers have geo-redundant backups turned off",
		Why: "Locally redundant backups alone cannot recover your database if an entire Azure region experiences an outage or disaster.",
		Fix: "In the PostgreSQL or MySQL flexible server, under Settings, Backup and restore, enable geo-redundant backups (backup.geoRedundantBackup = Enabled).", Learn: "https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-backup-restore"}
	sqlDBGeoBackup = Check{ID: "AZ-SQL-DB-GEO-BACKUP", Service: Azure, Area: "Backups", Severity: "medium", Title: "Azure SQL databases use geo-redundant backup storage", Problem: "Azure SQL databases use local or zone-only backup storage redundancy",
		Why: "Without geo-redundant backup storage (Geo or GeoZone), an Azure region outage can prevent restoring SQL databases.",
		Fix: "Configure Azure SQL database backup storage redundancy to Geo or GeoZone.", Learn: "https://learn.microsoft.com/azure/azure-sql/database/automated-backups-overview"}
	registryExport = Check{ID: "AZ-REGISTRY-EXPORT", Service: Azure, Area: "Containers", Severity: "medium", Title: "Container registries disable image export policy", Problem: "Container registries allow image export",
		Why: "Leaving exportPolicy enabled allows an attacker with registry access to export private images and embedded configuration outside your network boundary.",
		Fix: "On Premium container registries, disable the export policy (exportPolicy.status = disabled) alongside disabling public network access.", Learn: "https://learn.microsoft.com/azure/container-registry/data-loss-prevention"}
	registrySoftDelete = Check{ID: "AZ-REGISTRY-SOFTDELETE", Service: Azure, Area: "Containers", Severity: "medium", Title: "Container registries enable soft delete policy", Problem: "Container registries do not retain soft-deleted images and artefacts",
		Why: "Without a soft delete policy, deleted container images and tags are lost immediately and cannot be recovered after accidental deletion or sabotage.",
		Fix: "Enable the soft delete policy (policies.softDeletePolicy.status = enabled) on the container registry with an appropriate retention period.", Learn: "https://learn.microsoft.com/azure/container-registry/container-registry-soft-delete-policy"}
	sqlFirewall = Check{ID: "AZ-SQL-FIREWALL", Service: Azure, Area: "Databases", Severity: "critical", Title: "Azure SQL firewall rules do not open servers to the internet or all Azure services", Problem: "Azure SQL firewall rules allow all internet addresses or all Azure services",
		Why: "A 0.0.0.0 to 255.255.255.255 rule opens the SQL server to the whole internet, and 0.0.0.0 lets any Azure customer's tenant reach it.",
		Fix: "Remove 0.0.0.0 and 0.0.0.0 to 255.255.255.255 firewall rules on Azure SQL servers, disable public network access, and connect through private endpoints.", Learn: "https://learn.microsoft.com/azure/azure-sql/database/firewall-configure"}
	ossDBFirewall = Check{ID: "AZ-OSSDB-FIREWALL", Service: Azure, Area: "Databases", Severity: "critical", Title: "PostgreSQL and MySQL firewall rules do not open servers to the internet or all Azure services", Problem: "PostgreSQL or MySQL firewall rules allow all internet addresses or all Azure services",
		Why: "A 0.0.0.0 to 255.255.255.255 rule opens the database to the whole internet, and 0.0.0.0 lets any Azure customer's tenant reach it.",
		Fix: "Remove 0.0.0.0 and 0.0.0.0 to 255.255.255.255 firewall rules on PostgreSQL and MySQL flexible servers, disable public network access, and use private networking.", Learn: "https://learn.microsoft.com/azure/postgresql/flexible-server/concepts-firewall-rules"}
	aciPublic = Check{ID: "AZ-ACI-PUBLIC", Service: Azure, Area: "Containers", Severity: "high", Title: "Container Instances do not expose a public IP address", Problem: "Container Instances expose a public IP address",
		Why: "A container group with a public IP address can be probed and attacked directly from the internet without passing through private network controls.",
		Fix: "Deploy Azure Container Instances into a virtual network subnet with a Private IP address, or remove the public IP configuration.", Learn: "https://learn.microsoft.com/azure/container-instances/container-instances-vnet"}
	vmSSHPassword = Check{ID: "AZ-VM-SSH-PASSWORD", Service: Azure, Area: "Compute", Severity: "high", Title: "Linux virtual machines disable SSH password authentication", Problem: "Linux virtual machines allow SSH password authentication",
		Why: "Allowing password sign-in over SSH exposes Linux virtual machines to brute-force and credential-stuffing attacks.",
		Fix: "Configure Linux virtual machines to require SSH public keys or Microsoft Entra ID SSH login and set disablePasswordAuthentication to true.", Learn: "https://learn.microsoft.com/azure/virtual-machines/linux/mac-create-ssh-keys"}
	vmssSSHPassword = Check{ID: "AZ-VMSS-SSH-PASSWORD", Service: Azure, Area: "Compute", Severity: "high", Title: "Linux virtual machine scale sets disable SSH password authentication", Problem: "Linux virtual machine scale sets allow SSH password authentication",
		Why: "Allowing password sign-in over SSH exposes every Linux instance in the scale set to brute-force and credential-stuffing attacks.",
		Fix: "Configure Linux virtual machine scale sets to require SSH public keys or Microsoft Entra ID SSH login and set disablePasswordAuthentication to true.", Learn: "https://learn.microsoft.com/azure/virtual-machine-scale-sets/virtual-machine-scale-sets-overview"}
	vmPatchMode = Check{ID: "AZ-VM-PATCH-MODE", Service: Azure, Area: "Compute", Severity: "medium", Title: "Windows virtual machines enable automatic OS patching", Problem: "Windows virtual machines do not have automatic OS patching enabled",
		Why: "Manual or disabled Windows patching leaves internet-reachable and internal servers exposed to publicly known vulnerabilities past SLA windows.",
		Fix: "Set windowsConfiguration.patchSettings.patchMode to AutomaticByPlatform (recommended) or AutomaticByOS with enableAutomaticUpdates set to true.", Learn: "https://learn.microsoft.com/azure/virtual-machines/automatic-vm-guest-patching"}
	vmLinuxPatchMode = Check{ID: "AZ-VM-LINUX-PATCH-MODE", Service: Azure, Area: "Compute", Severity: "medium", Title: "Linux virtual machines enable automatic platform patching", Problem: "Linux virtual machines leave OS patching on ImageDefault instead of AutomaticByPlatform",
		Why: "Relying on ImageDefault leaves Linux servers exposed to kernel and package flaws unless an external patching tool keeps them current.",
		Fix: "Set linuxConfiguration.patchSettings.patchMode to AutomaticByPlatform on the Linux virtual machine (with provisionVMAgent enabled).", Learn: "https://learn.microsoft.com/azure/virtual-machines/automatic-vm-guest-patching"}
	vmManagedDisk = Check{ID: "AZ-VM-MANAGED-DISK", Service: Azure, Area: "Compute", Severity: "medium", Title: "Virtual machines use Azure managed OS disks", Problem: "Virtual machines still use unmanaged OS disks stored as blob VHDs",
		Why: "Unmanaged VHD disks bypass Azure RBAC disk access controls, private link export restrictions and modern snapshot protections.",
		Fix: "Convert unmanaged virtual machine OS disks to Azure managed disks.", Learn: "https://learn.microsoft.com/azure/virtual-machines/managed-disks-overview"}
	vmssAutoUpgrade = Check{ID: "AZ-VMSS-AUTO-UPGRADE", Service: Azure, Area: "Compute", Severity: "medium", Title: "Virtual machine scale sets turn on automatic OS image upgrades", Problem: "Virtual machine scale sets have automatic OS image upgrades turned off",
		Why: "Without automatic OS image upgrades enabled, scale set instances stay on stale base images missing OS security fixes.",
		Fix: "Enable upgradePolicy.automaticOSUpgradePolicy.enableAutomaticOSUpgrade on the virtual machine scale set.", Learn: "https://learn.microsoft.com/azure/virtual-machine-scale-sets/virtual-machine-scale-sets-automatic-upgrade"}
	diskEntraAuth = Check{ID: "AZ-DISK-ENTRA-AUTH", Service: Azure, Area: "Compute", Severity: "medium", Title: "Managed disks require Entra ID authorisation for uploads and downloads", Problem: "Managed disks allow shared access signature uploads and downloads without Entra ID authorisation",
		Why: "Without dataAccessAuthMode set to AzureActiveDirectory, anyone with a leaked disk shared access link can download or upload disk data without Entra ID sign-in.",
		Fix: "Set dataAccessAuthMode to AzureActiveDirectory on managed disks so uploads and downloads require Microsoft Entra ID authorisation.", Learn: "https://learn.microsoft.com/azure/virtual-machines/disks-enable-private-links-for-import-export-portal"}
	snapshotEntraAuth = Check{ID: "AZ-SNAPSHOT-ENTRA-AUTH", Service: Azure, Area: "Compute", Severity: "medium", Title: "Disk snapshots require Entra ID authorisation for exports and downloads", Problem: "Disk snapshots allow shared access signature exports and downloads without Entra ID authorisation",
		Why: "Without dataAccessAuthMode set to AzureActiveDirectory, anyone with a leaked snapshot shared access link can download the snapshot offline without Entra ID sign-in.",
		Fix: "Set dataAccessAuthMode to AzureActiveDirectory on disk snapshots so exports and downloads require Microsoft Entra ID authorisation.", Learn: "https://learn.microsoft.com/azure/virtual-machines/disks-enable-private-links-for-import-export-portal"}
	aksAzureRBAC = Check{ID: "AZ-AKS-AZURE-RBAC", Service: Azure, Area: "Containers", Severity: "medium", Title: "AKS clusters use Microsoft Entra ID and Azure RBAC for Kubernetes authorisation", Problem: "AKS clusters do not enable managed Microsoft Entra ID with Azure RBAC for Kubernetes authorisation",
		Why: "Without managed Entra ID and Azure RBAC, cluster access permissions have to be maintained separately inside Kubernetes instead of through central Azure roles and reviews.",
		Fix: "Enable managed Microsoft Entra ID integration (aadProfile.managed = true) and Azure RBAC for Kubernetes authorisation (aadProfile.enableAzureRBAC = true) on the AKS cluster.", Learn: "https://learn.microsoft.com/azure/aks/manage-azure-rbac"}
	aksAutoUpgrade = Check{ID: "AZ-AKS-AUTO-UPGRADE", Service: Azure, Area: "Containers", Severity: "medium", Title: "AKS clusters turn on an automatic upgrade channel", Problem: "AKS clusters have automatic upgrades turned off",
		Why: "Without an automatic upgrade channel, clusters fall behind on Kubernetes security patches and node image fixes.",
		Fix: "Set autoUpgradeProfile.upgradeChannel to patch, stable, rapid or node-image on the AKS cluster.", Learn: "https://learn.microsoft.com/azure/aks/auto-upgrade-cluster"}
	aksNodeOSUpgrade = Check{ID: "AZ-AKS-NODE-OS-UPGRADE", Service: Azure, Area: "Containers", Severity: "medium", Title: "AKS clusters enable managed node OS security upgrades", Problem: "AKS clusters leave node OS upgrades disabled or unmanaged",
		Why: "Without NodeImage or SecurityPatch node OS upgrade channels, cluster hosts fall behind on operating system security patches and kernel fixes.",
		Fix: "Set autoUpgradeProfile.nodeOSUpgradeChannel to NodeImage or SecurityPatch on the AKS cluster.", Learn: "https://learn.microsoft.com/azure/aks/auto-upgrade-node-os-image"}
	aksImageCleaner = Check{ID: "AZ-AKS-IMAGE-CLEANER", Service: Azure, Area: "Containers", Severity: "medium", Title: "AKS clusters enable Image Cleaner", Problem: "AKS clusters do not remove stale unused container images from nodes",
		Why: "Old container images left cached on cluster nodes expand local disk exposure and keep vulnerable packages around after deployments move on.",
		Fix: "Enable securityProfile.imageCleaner.enabled on the AKS cluster.", Learn: "https://learn.microsoft.com/azure/aks/image-cleaner"}
	logicAppTriggers = Check{ID: "AZ-LOGICAPP-TRIGGERS", Service: Azure, Area: "Automation", Severity: "high", Title: "Logic App HTTP triggers restrict allowed caller IP addresses", Problem: "Logic App HTTP triggers accept requests from any or broad internet addresses",
		Why: "An unrestricted HTTP trigger endpoint lets anyone on the internet who learns or guesses the URL invoke the workflow.",
		Fix: "In the Logic App, under Workflow settings, restrict Trigger access control to specific IP ranges or Only other Logic Apps.", Learn: "https://learn.microsoft.com/azure/logic-apps/logic-apps-securing-a-logic-app"}
	aksWorkloadIdentity = Check{ID: "AZ-AKS-WORKLOAD-IDENTITY", Service: Azure, Area: "Containers", Severity: "medium", Title: "AKS clusters enable OIDC issuer and Entra Workload Identity", Problem: "AKS clusters do not enable OIDC issuer and Microsoft Entra Workload Identity",
		Why: "Without OIDC issuer and Workload Identity, pods fall back to shared secrets or broad node identities to reach Azure resources.",
		Fix: "Enable oidcIssuerProfile.enabled and securityProfile.workloadIdentity.enabled on the AKS cluster, then move workloads to federated identities.", Learn: "https://learn.microsoft.com/azure/aks/workload-identity-overview"}
	aksDefenderSensor = Check{ID: "AZ-AKS-DEFENDER", Service: Azure, Area: "Containers", Severity: "medium", Title: "AKS clusters enable the Microsoft Defender threat detection sensor", Problem: "AKS clusters do not enable the Microsoft Defender threat detection sensor",
		Why: "Without the cluster security monitoring sensor enabled, suspicious pod execution, container escapes and Kubernetes API abuse are not detected at runtime.",
		Fix: "Enable securityProfile.defender.securityMonitoring.enabled on the AKS cluster and connect it to a Log Analytics workspace.", Learn: "https://learn.microsoft.com/azure/defender-for-cloud/defender-for-containers-enable"}
	aksRunCommand = Check{ID: "AZ-AKS-RUN-COMMAND", Service: Azure, Area: "Containers", Severity: "high", Title: "AKS clusters disable API server Run Command", Problem: "AKS clusters leave API server Run Command enabled",
		Why: "AKS Run Command lets authorised Azure callers run kubectl commands inside private clusters through the Azure control plane without direct network access.",
		Fix: "Set apiServerAccessProfile.disableRunCommand to true on the AKS cluster and manage access through private networking or audited jump hosts.", Learn: "https://learn.microsoft.com/azure/aks/command-invoke"}
	aksNodePublicIP = Check{ID: "AZ-AKS-NODE-PUBLIC-IP", Service: Azure, Area: "Containers", Severity: "high", Title: "AKS node pools do not assign public IP addresses to nodes", Problem: "AKS node pools assign public IP addresses directly to cluster nodes",
		Why: "Giving cluster nodes direct public IP addresses exposes underlying virtual machines to internet scanning and bypasses private ingress controls.",
		Fix: "Disable enableNodePublicIP on AKS agent pools and route inbound traffic through a load balancer, Application Gateway or private ingress.", Learn: "https://learn.microsoft.com/azure/aks/use-multiple-node-pools"}
	aksHTTPRouting = Check{ID: "AZ-AKS-HTTP-ROUTING", Service: Azure, Area: "Containers", Severity: "high", Title: "AKS clusters disable the legacy HTTP application routing add-on", Problem: "AKS clusters enable the legacy HTTP application routing add-on",
		Why: "The retired HTTP application routing add-on automatically creates public DNS records and exposes ingress routes to the internet without modern WAF or TLS controls.",
		Fix: "Disable addonProfiles.httpApplicationRouting on the AKS cluster and migrate ingress to Application Gateway for Containers or a hardened ingress controller.", Learn: "https://learn.microsoft.com/azure/aks/http-application-routing"}

	defenderPlans = Check{ID: "AZ-DEFENDER-PLANS", Service: Azure, Area: "Defender for Cloud", Severity: "medium", Title: "Defender for Cloud watches servers, storage, key vaults, SQL, PostgreSQL, MySQL, Cosmos DB, web apps, API Management and containers", Problem: "Defender for Cloud does not watch everything you run",
		Why: "Without the plan for a kind of resource, Defender does not raise an alert when somebody attacks it.",
		Fix: "In Defender for Cloud, under Environment settings, turn on the plans for what you run. Microsoft charges for each of them.", Learn: "https://learn.microsoft.com/azure/defender-for-cloud/defender-for-cloud-introduction"}
	defenderARM = Check{ID: "AZ-DEFENDER-ARM", Service: Azure, Area: "Defender for Cloud", Severity: "medium", Title: "Defender for Resource Manager is enabled on every subscription", Problem: "Defender for Resource Manager is turned off",
		Why: "Without Defender for Resource Manager, suspicious control-plane actions such as mass role grants or resource deletion do not raise alerts.",
		Fix: "In Defender for Cloud, under Environment settings, turn on Defender for Resource Manager for each subscription.", Learn: "https://learn.microsoft.com/azure/defender-for-cloud/defender-for-resource-manager-introduction"}
	defenderCSPM = Check{ID: "AZ-DEFENDER-CSPM", Service: Azure, Area: "Defender for Cloud", Severity: "medium", Title: "Defender Cloud Security Posture Management is enabled on every subscription", Problem: "Defender Cloud Security Posture Management is on the Free tier",
		Why: "Without the Standard CloudPosture plan, Defender for Cloud does not provide attack-path analysis, agentless scanning or data-aware posture alerts across the subscription.",
		Fix: "In Defender for Cloud, under Environment settings, turn on Defender CSPM (CloudPosture) for each subscription.", Learn: "https://learn.microsoft.com/azure/defender-for-cloud/concept-cloud-security-posture-management"}
	defenderContacts = Check{ID: "AZ-DEFENDER-CONTACTS", Service: Azure, Area: "Defender for Cloud", Severity: "medium", Title: "Defender for Cloud has security contact email notifications enabled", Problem: "Defender for Cloud has no security contact or alert notifications turned off",
		Why: "Without an active security contact and alert notifications, high-severity security alerts and compromise warnings may go unnoticed.",
		Fix: "In Defender for Cloud, under Environment settings, Email notifications, configure a monitored security email address (or Owner role notifications) and enable alert notifications.", Learn: "https://learn.microsoft.com/azure/defender-for-cloud/configure-email-notifications"}
	defenderMDE = Check{ID: "AZ-DEFENDER-MDE", Service: Azure, Area: "Defender for Cloud", Severity: "medium", Title: "Defender for Cloud integrates with Microsoft Defender for Endpoint", Problem: "Defender for Cloud integration with Microsoft Defender for Endpoint is turned off",
		Why: "Without Defender for Endpoint integration enabled, Defender for Cloud cannot correlate endpoint detections or automate server onboarding across the subscription.",
		Fix: "In Defender for Cloud, under Environment settings, Integrations, enable Microsoft Defender for Endpoint integration (WDATP).", Learn: "https://learn.microsoft.com/azure/defender-for-cloud/integration-defender-for-endpoint"}
	defenderMDA = Check{ID: "AZ-DEFENDER-MDA", Service: Azure, Area: "Defender for Cloud", Severity: "medium", Title: "Defender for Cloud integrates with Microsoft Defender for Cloud Apps", Problem: "Defender for Cloud integration with Microsoft Defender for Cloud Apps is turned off",
		Why: "Without Defender for Cloud Apps integration enabled, suspicious Azure Resource Manager control-plane activity is not shared with cloud app threat detection.",
		Fix: "In Defender for Cloud, under Environment settings, Integrations, enable Microsoft Defender for Cloud Apps integration (MCAS).", Learn: "https://learn.microsoft.com/azure/defender-for-cloud/integration-defender-for-cloud-apps"}
	activityLogAlerts = Check{ID: "AZ-ACTIVITY-ALERTS", Service: Azure, Area: "Monitoring", Severity: "medium", Title: "Activity Log alerts monitor critical Azure policy, network, security and SQL firewall changes", Problem: "Critical Azure control-plane changes lack enabled subscription Activity Log alerts",
		Why: "Without enabled subscription-wide Activity Log alerts tied to an action group, changes to Azure Policy assignments, network security groups, Defender security solutions or SQL firewall rules can go unnoticed.",
		Fix: "In Azure Monitor, under Alerts, create enabled subscription-scoped Activity Log alert rules with an action group for policy assignments, network security groups, security solutions and SQL firewall rules.", Learn: "https://learn.microsoft.com/azure/azure-monitor/alerts/alerts-create-activity-log-alert-rule"}
)
