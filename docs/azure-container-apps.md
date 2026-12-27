# Deploying to Azure

There are two ways to run Numbat in Azure. Both keep everything in your own subscription.

| | Azure Container Apps | Azure Kubernetes Service |
| --- | --- | --- |
| Best for | Most organisations | Teams that already run AKS |
| Database storage | Premium Azure Files share, over NFS | Managed disk |
| Traffic to storage | Stays in your virtual network, but **is not encrypted in transit**, because Container Apps does not support that for NFS | Encrypted if you turn on encryption at host for the nodes |
| Template | [`deploy/azure`](../deploy/azure) | [`deploy/k8s`](../deploy/k8s) |

If your security policy requires encryption for all traffic inside the network, use AKS.

## 1. Register an app in Entra ID

Create a single-tenant app registration and a client secret. Numbat uses it for sign-in and to read Microsoft 365 settings.

**Decide who gets in.** People without a role cannot sign in. Give out roles in one of two ways:

- **Groups.** Add the `groups` claim to ID tokens, and set `entraGroupRoleMap` to pairs such as `11111111-aaaa-bbbb-cccc-000000000001=admin,22222222-aaaa-bbbb-cccc-000000000002=approver`.
- **App roles.** Create app roles called `viewer`, `analyst`, `operator`, `approver` and `admin`. Use these if people may be in more than 200 groups, because Entra ID then leaves the groups out.

**Let Numbat read Microsoft 365.** Add these as *application* permissions and grant admin consent. All of them are read-only, and you can leave any of them out:

| Permission | What it is for |
| --- | --- |
| `Organization.Read.All` | Tenant name and domains |
| `DeviceManagementManagedDevices.Read.All` | Intune compliance |
| `Policy.Read.All` | Conditional Access, Entra ID authorisation policy, admin consent request policy, default app management policy, cross-tenant access default policy and authentication methods policy (or use `Policy.Read.AuthenticationMethod` for authentication methods only) |
| `Policy.Read.DeviceConfiguration` | Optional: Entra ID device registration MFA requirement and Windows LAPS setting |
| `GroupMember.Read.All` | Recognising emergency accounts, if your policies leave them out through a group |
| `AuditLog.Read.All` | MFA registration. Also needs an Entra ID P1 licence |
| `RoleManagement.Read.Directory` | Administrator roles, with PIM detail on Entra ID P2 |
| `SecurityEvents.Read.All` | Secure Score |
| `Application.Read.All` | App secrets, and the permissions apps hold |
| `SharePointTenantSettings.Read.All` | Optional: SharePoint and OneDrive external sharing, guest resharing and legacy authentication |
| `Vulnerability.Read.All`, `Score.Read.All` on WindowsDefenderATP | Defender for Endpoint vulnerabilities, exposure score and device secure score |
| `Machine.Read.All` on WindowsDefenderATP | Optional: Defender for Endpoint sensor health and onboarded device counts |
| `Alert.Read.All` on WindowsDefenderATP | Optional: Defender for Endpoint active High and Critical alerts |

Anything Numbat cannot read is listed on the **Microsoft 365** page with the permission it needs. It is left out of scores, not counted as a pass.

## 2. Put the secrets in Key Vault

Use a Key Vault with Azure role-based access control.

| Name | What it is |
| --- | --- |
| `numbat-session-secret` | At least 32 random characters, such as from `openssl rand -base64 48`. **Keep a copy.** A restored backup needs it |
| `numbat-oidc-secret` | The app registration's client secret |
| `numbat-graph-secret` | The same client secret, or that of a second app registration if you keep them apart |
| `numbat-alert-hmac-secret` | A random value that signs outgoing alerts |

## 3. Deploy

### Azure Container Apps

Edit [`main.bicepparam`](../deploy/azure/main.bicepparam), preview the changes, then deploy:

```bash
az deployment group what-if --subscription <subscription> --resource-group <resource group> \
  --template-file deploy/azure/main.bicep --parameters deploy/azure/main.bicepparam

az deployment group create --subscription <subscription> --resource-group <resource group> \
  --template-file deploy/azure/main.bicep --parameters deploy/azure/main.bicepparam
```

You need permission to assign roles on the Key Vault, because the template gives Numbat's identity the **Key Vault Secrets User** role.

The template:

- creates a virtual network, or uses a subnet you give it
- keeps Numbat off the internet, unless you set `internalOnly` to `false`
- creates private DNS for its address, a premium file share, and a log workspace

Then:

1. Add the `redirectUri` output to the app registration as a web redirect URI.
2. Make sure agents and administrators can reach the virtual network, and that they use its private DNS.
3. Open the `serverUrl` output.

**Upgrades.** Change `containerImage` and deploy again. Azure starts the new version first. It waits for the old one to stop before it opens the database, so expect a few seconds when Numbat cannot be reached. Agents try again by themselves.

### Azure Kubernetes Service

Create a `numbat-secrets` Kubernetes secret that holds the [required settings](configuration.md), for example with the Key Vault CSI driver. Then apply the manifests, naming the context:

```bash
kubectl --context <context> apply -f deploy/k8s/deployment.yaml -f deploy/k8s/networkpolicy.yaml
kubectl --context <context> label namespace <namespace of your ingress controller> numbat-access=ingress
```

Put your ingress controller in front of the `numbat-server` service, with TLS. The [network policy](../deploy/k8s/networkpolicy.yaml) lets nothing else connect to Numbat, so without that label nobody can. For a network with no internet access, remove the outbound HTTPS rule from it first.

A network policy only works if your cluster enforces them. In Azure Kubernetes Service, that is a choice you make when you create the cluster.

## 4. Check it

Sign in as an administrator and open **Settings**, then **Health**. Every check should be good, and **What Numbat connects to** should match what you expect to allow through your firewall.

Next: [keep vulnerability data current](vulnerability-data.md), [roll out the agent](intune-deployment.md) and [set up alerts](operations-and-monitoring.md).
