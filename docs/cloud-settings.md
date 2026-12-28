# Cloud settings

Most break-ins to cloud services do not need a vulnerability. They need a setting that somebody left open. Numbat reads how your services are set up every six hours, and shows what lets more people in than it should: **Cloud settings**, in the console.

It only reads. It never changes a setting, and has no permission to.

## Azure

Numbat uses the app registration that it has for Microsoft 365.

1. Give the app the **Reader** role on your root management group. For less, give it on single subscriptions. In the Azure portal, that is under **Access control (IAM)**.
2. Set `NUMBAT_AZURE=true` and restart the server.

It asks [Azure Resource Graph](https://learn.microsoft.com/azure/governance/resource-graph/overview), so allow HTTPS to `management.azure.com`. Reader can see how things are set up. It cannot see what is in your storage, databases or key vaults.

Numbat checks:

| Area | What should be true |
| --- | --- |
| Network | No network security group lets the internet reach remote access, databases or file shares, public network interfaces sit behind a network security group, Application Gateways and Front Door WAF policies run in Prevention mode (with Application Gateway TLS 1.2 or newer), Azure Firewalls and Firewall Policies set Threat Intelligence to Deny mode, and API Management services have no public address and disable TLS 1.0, TLS 1.1 and SSL 3.0 |
| Storage | No anonymous access, encrypted connections only with TLS 1.2 or newer, cross-tenant replication disabled, default to Entra ID authorisation enabled, SFTP and local user accounts disabled, and access limited to the networks that need it. Nothing opens with a key |
| Compute | Managed disks do not allow public network access and require Entra ID authorisation for uploads and downloads, virtual machines and virtual machine scale sets turn on encryption at host and Trusted Launch with Secure Boot and vTPM, Linux virtual machines and scale sets disable SSH password authentication, Azure Virtual Desktop host pools and workspaces have no public address, and Batch accounts disable shared key authentication and have no public address |
| Secrets | Deleted secrets can be recovered (soft delete and purge protection), key vaults use Azure RBAC and only answer the networks that need them, Managed HSMs turn on purge protection and restrict network access, and App Configuration stores disable local access keys and have no public address |
| Backups | Recovery Services vaults and Azure Backup vaults keep soft delete turned on and enable backup immutability, and PostgreSQL and MySQL flexible servers retain backups for at least 14 days |
| Databases | SQL, SQL Managed Instances, PostgreSQL, MySQL and Cosmos DB servers have no public address, SQL firewall rules do not allow `0.0.0.0` (all Azure services) or `0.0.0.0` to `255.255.255.255` (the entire internet), SQL servers and SQL Managed Instances require TLS 1.2 or newer and only accept sign-ins from Entra ID, PostgreSQL flexible servers only accept sign-ins from Entra ID, Cosmos DB accounts disable local master keys, require TLS 1.2 or newer and block key-based metadata changes, Redis caches close port 6379, require TLS 1.2 or newer and have no public address, and Redis Enterprise clusters require TLS 1.2 or newer and have no public address |
| Messaging | Service Bus and Event Hubs namespaces disable local SAS keys, require TLS 1.2 or newer and have no public address, Communication Services disable local key authentication, and Event Grid topics, domains and namespaces, SignalR services, Web PubSub services and Azure Relay namespaces disable local access keys (where supported) and have no public address |
| Containers | Images cannot be downloaded without signing in, registries have no shared administrator, disable image export policy and have no public address, Container Apps reject plain HTTP ingress, Container Apps environments have no public address, and AKS clusters enable RBAC, managed Entra ID with Azure RBAC for Kubernetes authorisation, disable local admin accounts, keep the API server private or IP-restricted, enable a Kubernetes network policy plugin, run the Azure Policy add-on, enable OIDC issuer and Entra Workload Identity, run the Microsoft Defender threat detection sensor and turn on an automatic upgrade channel |
| Web apps | Only encrypted connections with TLS 1.2 or newer (including SCM/Kudu endpoints), no unencrypted FTP, remote debugging turned off, and Static Web Apps have no public address |
| Automation | Automation accounts disable local authentication and have no public address, and Consumption Logic App HTTP triggers restrict allowed caller IP addresses |
| AI services | AI services accounts, AI Search services and Azure Bot services disable local authentication keys and restrict network access, and Machine Learning workspaces have no public address |
| Data | Data Factories, Synapse workspaces, Databricks workspaces, Data Explorer clusters and Purview accounts (including managed resources) have no public address, Synapse workspaces only accept sign-ins from Entra ID, Databricks workspaces use secure cluster connectivity, Data Explorer clusters enable disk encryption, and Azure Maps accounts disable local key authentication |
| Monitoring | Log Analytics workspaces retain logs for at least 90 days and disable local key authentication, Application Insights components disable local authentication and block public query access, and Managed Grafana workspaces have no public address and disable static API keys |
| IoT | IoT hubs disable local SAS key authentication, require TLS 1.2 or newer and have no public address |
| Access | No more than three owners for each subscription, and no app among them |
| Defender for Cloud | The plan is on for Resource Manager and Cloud Security Posture Management (`CloudPosture`) on every subscription, and for the servers (including virtual machine scale sets), storage, key vaults, SQL servers, PostgreSQL and MySQL servers, Cosmos DB accounts, web apps, API Management and containers (registries and AKS) that you run. Other plans are not checked |

It also lists what Defender for Cloud itself recommends.

### How it is judged

- **What does not say is not counted as good.** A storage account can have no value for anonymous access, and an older one may then allow it. [Microsoft's own script](https://learn.microsoft.com/azure/storage/blobs/anonymous-read-access-prevent) lists those with the open ones. Numbat shows them as not known, so that you look at them.
- **Rules for the network are read in order.** Azure uses the first one that fits, so a rule that blocks can come before one that allows. It only counts if it blocks everybody, for everything behind the group. A security group that nothing uses opens nothing.
- **Each network security group is judged by itself.** Something else can still stand in the way: a second group, a firewall, or a machine that has no public address. Numbat checks public network interfaces for a network security group on the interface or its subnet (reporting unreadable or cross-subscription subnets as not known), but does not read rules of Azure Firewall or Virtual Network Manager.
- **A group of people counts as one owner.** Numbat cannot see who is in it, so it asks you to look. People who can become an owner through Privileged Identity Management, and are not one now, are not counted.
- **If Numbat cannot see a single subscription, it says so.** It does not show an empty list as good news.
- **Azure SQL Server firewall rules are checked for broad access.** Numbat flags rules allowing `0.0.0.0` (all Azure services) or `0.0.0.0` to `255.255.255.255` (all internet addresses), skipping servers whose public network access is disabled. Narrower IP ranges are not judged.
- **Web app TLS, FTP and remote debugging settings can come back empty.** In Azure Resource Graph, `siteConfig` properties (`minTlsVersion`, `scmMinTlsVersion`, `ftpsState` and `remoteDebuggingEnabled`) may be omitted depending on the API version or resource state. Numbat shows those as not known, never as passed.
- **Virtual machine security profile properties can be omitted.** Older virtual machines or API versions may omit `encryptionAtHost`, `securityType` or `uefiSettings`. Numbat reports those as not known, never as passed.

## Azure DevOps

Numbat uses the app registration that it has for Microsoft 365. Azure DevOps does not go by the permissions of the app in Entra ID. It treats the app like a person.

1. In Azure DevOps, under **Organisation settings**, **Users**, add the app by its name. Give it **Basic** access, which can cost a licence, and add it to the **Readers** of each project.
2. To see service connections and variable groups as well, make it a **Reader** of those, under **Security** in each project's service connections and library.
3. Set `NUMBAT_AZURE_DEVOPS_ORG` to the name of your organisation, which is the part after `dev.azure.com/`, and restart the server. Allow HTTPS to `dev.azure.com`.

Numbat checks that:

| Area | What should be true |
| --- | --- |
| Projects | No project is public |
| Code | Every change to the default branch of a repository needs a reviewer, whoever changed it last cannot be the one who approves it, approvals reset when new commits are pushed, pull request comments must be resolved before merging, and pull requests pass a required build validation check |
| Connections | Each pipeline has to be allowed to use a service connection, connections enforce an active approval, branch control or required template check, and connections to Azure have no stored secret |
| Pipelines | Pipelines only reach their own project and the repositories that they name, builds of forks get no secrets and require a team member comment before building, nobody can slip commands into a pipeline, status badges require signing in, classic build and release pipeline creation is disabled, self-hosted agent pools restrict pipeline permissions, and deployment environments restrict pipeline permissions and enforce an active approval, branch control or required template check |
| Variables | Nothing in a variable group that is named like a password can be read, each pipeline has to be allowed to use a variable group, and secure files restrict pipeline permissions and enforce an active approval, branch control or required template check |

- A branch policy only counts when it stops a change, and when people cannot approve a pull request that they opened. Who may bypass the policies is not checked.
- Resetting reviewer votes on new commits and comment resolution are only checked on repositories that already have a blocking reviewer policy. Missing settings are shown as not known, never as passed.
- Azure DevOps only lists what the app may see, and does not say that there is more. Numbat says "that the app can see" for that reason. If it lists no repository at all, the result is not known.
- To find passwords, Numbat looks at the name of a variable, and at whether it is locked. It never keeps or shows the value.
- Policies of the whole organisation, under **Organisation settings**, **Policies**, are not checked yet.

## Jira and Confluence

Set `NUMBAT_ATLASSIAN_SITE` to the address of your site, such as `https://agency.atlassian.net`, and restart the server. Allow HTTPS to that address.

There is no account and no token. Numbat asks **without signing in**, every six hours, and reports what it gets, because anybody on the internet gets the same:

- Projects, saved searches and dashboards in Jira
- Whether strangers can look up your staff or create work items
- Spaces in Confluence, also archived ones, because people can still read those

It only reads names. It does not open work items or pages.

- **Jira documents that it answers these questions without a sign-in**, so an empty list means that nothing of the kind is public. If it refuses instead, something may be in between, and the result is not known.
- **Confluence does not say that.** A list of spaces is proof that they are public. If it asks for a sign-in, Numbat shows the result as not known, and tells you how to look yourself.
- If your site only accepts some networks, strangers elsewhere may see less than Numbat does.

## Frameworks and hunting queries

Connected cloud checks and deepened Entra ID and Defender for Endpoint checks map into:

- **CIS Controls and Benchmarks**: `CIS-M365-2.1` (SPF hard fail, DKIM signing and DMARC reject enforcement), `CIS-M365-5.1.2` (app registration, user consent, risky app consent, tenant creation, security group creation, BitLocker recovery key access and admin consent workflow), `CIS-M365-5.1.4.1` (restrict which users can join devices to Entra ID), `CIS-M365-5.1.4.2` (MFA required to register or join devices), `CIS-M365-5.1.4.3` (limit maximum Entra ID devices per user to 20 or fewer), `CIS-M365-5.1.4.4` (do not make every user a local administrator when joining devices to Entra ID), `CIS-M365-5.1.6` (guest access, invitations, default cross-tenant B2B collaboration, direct connect and inbound MFA/device trust, and no guest directory role holders), `CIS-M365-5.2.2.6` (Conditional Access sign-in risk policy), `CIS-M365-5.2.2.7` (Conditional Access user risk policy), `CIS-M365-5.2.2.8` (administrator sign-in frequency and non-persistent browser sessions), `CIS-M365-5.2.2.10` (security info registration protection), `CIS-M365-5.2.2.12` (block OAuth device code sign-in flow), `CIS-M365-5.2.3` (SMS and Voice MFA, unified authentication methods policy migration, Microsoft Authenticator push context and registration campaign, FIDO2/passkey enablement and Email OTP restriction), `CIS-M365-7.2` (SharePoint and OneDrive sharing, external sharing domain restrictions, guest invitation account matching, legacy authentication, idle session sign-out and unmanaged device sync), `CIS-AZURE-1` (network perimeter, broad SQL firewall rules, unrestricted Logic App HTTP triggers, unprotected public interfaces, Application Gateway WAF, Front Door WAF, public storage, anonymous container registries, open AKS API servers, public managed disks and web apps with remote debugging), `CIS-AZURE-2` (Key Vault soft delete, purge protection, Azure RBAC and network restrictions), `CIS-AZURE-3` (Microsoft Defender for Cloud workload plans, Resource Manager and CSPM), `CIS-AZURE-4` (subscription owner limits and no app owners), `CIS-AZURE-5` (Linux SSH password authentication, managed disk Entra ID authorisation and AKS RBAC, Azure RBAC, local admin accounts, network policies and Azure Policy add-on), and `CIS-AZURE-6` (Log Analytics 90-day retention and local key authentication disabled)
- **ISO/IEC 27001:2022**: `A.5.23` (cloud services posture), `A.8.1` (endpoint disk encryption, Intune device compliance and no jailbroken or rooted mobile devices), `A.8.13` (Recovery Services vault and Backup vault soft delete and backup immutability, plus PostgreSQL and MySQL backup retention of at least 14 days), and `A.8.16` (Defender sensor health and active High or Critical alerts)
- **NIST CSF 2.0**: `PR.DS-02` (Azure Application Gateways, storage, SQL, SQL Managed Instances, Cosmos DB, Redis, Redis Enterprise, Service Bus, Event Hubs, Container Apps, web apps and SCM endpoints, IoT hub and API Management HTTPS/FTPS/SSL and TLS 1.2 or newer), `PR.DS-11` (Recovery Services vault and Backup vault soft delete and backup immutability, plus PostgreSQL and MySQL backup retention of at least 14 days), and `DE.CM-09` (Defender sensor health and active High or Critical alerts)

The Defender XDR and Microsoft Sentinel hunting pack holds 25 queries, including `KQL-ENTRA-APP-CONSENT`, `KQL-ENTRA-CREDS-ROLES`, `KQL-ENTRA-DEVICE-JOIN`, `KQL-ENTRA-CA-POLICY-CHANGES`, `KQL-ENTRA-PIM-ACTIVATIONS` and `KQL-ENTRA-SECINFO-REG` over Entra ID `AuditLogs`, `KQL-DEFENDER-SENSOR-HEALTH` over `DeviceInfo`, `KQL-LINUX-SSH-BRUTEFORCE` over `DeviceLogonEvents`, `KQL-ENTRA-CROSS-TENANT-ACCESS`, `KQL-INTUNE-UNMANAGED-MOBILE`, `KQL-ENTRA-RISKY-SIGNINS` and `KQL-ENTRA-DEVICE-CODE-SIGNINS` over `SigninLogs`, `KQL-SPO-ANONYMOUS-LINKS` and `KQL-EXO-MAILBOX-FORWARDING` over `OfficeActivity`, and `KQL-AZURE-BACKUP-VAULT-TAMPER`, `KQL-AZURE-KEYVAULT-ACCESS` and `KQL-AZURE-SQL-PUBLIC-AUDIT` over `AzureDiagnostics`. Microsoft 365 checks also evaluate Conditional Access sign-in risk (`M365-CA-SIGNIN-RISK`), user risk (`M365-CA-USER-RISK`), administrator session controls (`M365-CA-ADMIN-SESSION`), security info registration protection (`M365-CA-REG-SECURITY-INFO`) and device code flow blocking (`M365-CA-DEVICE-CODE-FLOW`) policies, risky application user consent (`M365-ENTRA-RISKY-CONSENT`), Microsoft Authenticator registration campaign (`M365-ENTRA-REG-CAMPAIGN`), report explicit per-domain SPF (`M365-EXO-SPF`), DKIM (`M365-EXO-DKIM`) and DMARC (`M365-EXO-DMARC`) findings, and check Intune disk encryption (`M365-INTUNE-ENCRYPTION`), stale check-in (`M365-INTUNE-STALE`) and jailbroken or rooted mobile devices (`M365-INTUNE-JAILBROKEN`). Proved attack paths cover failing cloud and Microsoft 365 findings including public SQL Managed Instance data endpoints (`AP-CLOUD-AZURE-SQLMI-PUBLIC`), broad SQL firewall rules (`AP-CLOUD-AZURE-SQL-FIREWALL`), unrestricted Logic App HTTP triggers (`AP-CLOUD-AZURE-LOGICAPP-TRIGGERS`), AKS clusters without Kubernetes RBAC (`AP-CLOUD-AZURE-AKS-RBAC`), Redis caches with unencrypted port 6379 open (`AP-CLOUD-AZURE-REDIS-PLAINTEXT`), Managed HSMs without purge protection (`AP-CLOUD-AZURE-MHSM-PURGE`), Linux SSH password sign-in (`AP-CLOUD-AZURE-VM-SSH-PASSWORD`), managed disks without Entra ID authorisation (`AP-CLOUD-AZURE-DISK-AUTH`), open Managed HSM network access (`AP-CLOUD-AZURE-MHSM-NETWORK`), public API Management gateways (`AP-CLOUD-AZURE-APIM-NETWORK`), public Container Apps environments (`AP-CLOUD-AZURE-CONTAINERAPP-ENV`), Cosmos DB key-based metadata writes (`AP-CLOUD-AZURE-COSMOS-KEY-WRITE`), AKS clusters without network policies (`AP-CLOUD-AZURE-AKS-NET-POLICY`), VM scale sets without Trusted Launch (`AP-CLOUD-AZURE-VMSS-UNTRUSTED`), risky app user consent (`AP-CLOUD-ENTRA-RISKY-CONSENT`), missing high-risk sign-in policies (`AP-CLOUD-M365-SIGNIN-RISK`), missing high-risk user policies (`AP-CLOUD-M365-USER-RISK`), unprotected security info registration (`AP-CLOUD-M365-REG-SECINFO`), unblocked OAuth device code sign-in flow (`AP-CLOUD-M365-DEVICE-CODE-FLOW`), jailbroken or rooted mobile devices (`AP-CLOUD-INTUNE-JAILBROKEN`), device registration without MFA (`AP-CLOUD-ENTRA-DEVICE-JOIN-MFA`) and automatic local administrator rights on Entra join (`AP-CLOUD-ENTRA-JOIN-LOCAL-ADMIN`). Evidence packs include `10-cloud-settings.csv` and `11-m365-checks.csv` alongside the technical HTML report. You can also download either file directly from the console (`Export CSV` on Cloud settings via `GET /api/v1/cloud?format=csv`, and `Export checks CSV` on Microsoft 365 via `GET /api/v1/m365?format=checks-csv`).
