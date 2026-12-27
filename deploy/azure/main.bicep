// Numbat on Azure Container Apps, reachable only from your virtual network.
//
// Everything is created in your subscription, in one region. The database is on an NFS file share, because
// SQLite is not safe on the SMB shares that Container Apps uses by default. NFS traffic between the app and
// the share stays inside your virtual network, but Container Apps cannot encrypt it. If your policy needs it
// encrypted, use AKS with a managed disk instead (deploy/k8s).

targetScope = 'resourceGroup'

@description('Azure region for everything that is created.')
param location string = 'australiaeast'

@description('Short name used for every resource.')
@minLength(3)
@maxLength(24)
param environmentName string = 'numbat-prod'

@description('Numbat container image. Copy it to your own registry for production.')
param containerImage string = 'ghcr.io/jusso-dev/numbat:1.0.0'

@description('Your registry, such as myregistry.azurecr.io, if the image needs a sign-in to pull. Give the managed identity the AcrPull role on it.')
param registryServer string = ''

@description('Small image used once at start-up, as root, to give Numbat ownership of its folder on the share.')
param setupImage string = 'mcr.microsoft.com/azurelinux/base/core:3.0'

@description('Keep Numbat off the internet. Agents and people then need a route to the virtual network, such as a VPN, ExpressRoute or Microsoft Entra Private Access.')
param internalOnly bool = true

@description('Existing subnet for Container Apps: /27 or larger, empty, delegated to Microsoft.App/environments, with the Microsoft.Storage service endpoint. Leave empty to create a virtual network.')
param infrastructureSubnetId string = ''

@description('Address range of the virtual network, if one is created.')
param virtualNetworkAddressPrefix string = '10.60.0.0/24'

@description('Range within it for Container Apps.')
param infrastructureSubnetPrefix string = '10.60.0.0/26'

@description('Microsoft Entra ID tenant ID.')
param entraTenantId string

@description('Client ID of the Entra ID app registration.')
param entraClientId string

@description('Address people sign in at, ending in /api/v1/auth/oidc/callback. Leave empty to use the address Azure gives the app, then add the redirectUri output to the app registration.')
param entraRedirectUri string = ''

@description('Who gets which role, as groupObjectId=role pairs separated by commas. People without a role cannot sign in.')
param entraGroupRoleMap string

@description('Key Vault that holds numbat-session-secret, numbat-oidc-secret, numbat-graph-secret and numbat-alert-hmac-secret. It must use Azure role-based access control.')
param keyVaultName string

@description('Resource group of the Key Vault.')
param keyVaultResourceGroup string = resourceGroup().name

@description('Download vulnerability data every day. If false, import a file at least weekly.')
param onlineFeeds bool = false

var createNetwork = empty(infrastructureSubnetId)
var subnetId = createNetwork ? '${virtualNetwork.id}/subnets/container-apps' : infrastructureSubnetId
var networkId = createNetwork ? virtualNetwork.id : split(infrastructureSubnetId, '/subnets/')[0]
var appAddress = '${environmentName}.${containerAppEnv.properties.defaultDomain}'
var redirectUri = empty(entraRedirectUri) ? 'https://${appAddress}/api/v1/auth/oidc/callback' : entraRedirectUri

resource virtualNetwork 'Microsoft.Network/virtualNetworks@2024-05-01' = if (createNetwork) {
  name: '${environmentName}-vnet'
  location: location
  properties: {
    addressSpace: {
      addressPrefixes: [virtualNetworkAddressPrefix]
    }
    subnets: [
      {
        name: 'container-apps'
        properties: {
          addressPrefix: infrastructureSubnetPrefix
          delegations: [
            {
              name: 'container-apps'
              properties: {
                serviceName: 'Microsoft.App/environments'
              }
            }
          ]
          serviceEndpoints: [
            {
              service: 'Microsoft.Storage'
            }
          ]
        }
      }
    ]
  }
}

// The identity exists before the app, so it can already read the secrets when the app first starts.
resource identity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${environmentName}-identity'
  location: location
}

module keyVaultAccess 'keyvault-access.bicep' = {
  name: '${environmentName}-keyvault-access'
  scope: resourceGroup(keyVaultResourceGroup)
  params: {
    keyVaultName: keyVaultName
    principalId: identity.properties.principalId
  }
}

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${environmentName}-logs'
  location: location
  properties: {
    sku: {
      name: 'PerGB2018'
    }
    // Audit log seals are written here, which is what proves the audit log was not rewritten.
    retentionInDays: 365
  }
}

resource storageAccount 'Microsoft.Storage/storageAccounts@2024-01-01' = {
  name: 'numbat${uniqueString(resourceGroup().id, environmentName)}'
  location: location
  sku: {
    name: 'Premium_ZRS'
  }
  kind: 'FileStorage'
  properties: {
    minimumTlsVersion: 'TLS1_2'
    // An NFS share cannot be mounted by Container Apps while this is on. Nothing else uses this account, and
    // the firewall below only lets the app's subnet in.
    supportsHttpsTrafficOnly: false
    allowBlobPublicAccess: false
    allowSharedKeyAccess: false
    networkAcls: {
      defaultAction: 'Deny'
      bypass: 'None'
      virtualNetworkRules: [
        {
          id: subnetId
          action: 'Allow'
        }
      ]
    }
  }
}

resource fileServices 'Microsoft.Storage/storageAccounts/fileServices@2024-01-01' = {
  parent: storageAccount
  name: 'default'
  properties: {
    shareDeleteRetentionPolicy: {
      enabled: true
      days: 14
    }
  }
}

resource dataShare 'Microsoft.Storage/storageAccounts/fileServices/shares@2024-01-01' = {
  parent: fileServices
  name: 'numbat-data'
  properties: {
    enabledProtocols: 'NFS'
    rootSquash: 'NoRootSquash' // so that the setup container can hand the folder to Numbat
    shareQuota: 100 // the smallest premium share
  }
}

resource containerAppEnv 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${environmentName}-env'
  location: location
  properties: {
    vnetConfiguration: {
      infrastructureSubnetId: subnetId
      internal: internalOnly
    }
    workloadProfiles: [
      {
        name: 'Consumption'
        workloadProfileType: 'Consumption'
      }
    ]
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logAnalytics.properties.customerId
        sharedKey: logAnalytics.listKeys().primarySharedKey
      }
    }
  }
}

resource envStorage 'Microsoft.App/managedEnvironments/storages@2024-10-02-preview' = {
  parent: containerAppEnv
  name: 'numbatdata'
  properties: {
    nfsAzureFile: {
      server: '${storageAccount.name}.file.${environment().suffixes.storage}'
      shareName: '/${storageAccount.name}/${dataShare.name}'
      accessMode: 'ReadWrite'
    }
  }
}

// Without this, the app's address does not resolve from the virtual network.
module privateDns 'private-dns.bicep' = if (internalOnly) {
  name: '${environmentName}-private-dns'
  params: {
    domain: containerAppEnv.properties.defaultDomain
    staticIp: containerAppEnv.properties.staticIp
    virtualNetworkId: networkId
    linkName: '${environmentName}-link'
  }
}

resource numbatApp 'Microsoft.App/containerApps@2024-10-02-preview' = {
  name: environmentName
  location: location
  identity: {
    type: 'UserAssigned'
    userAssignedIdentities: {
      '${identity.id}': {}
    }
  }
  properties: {
    managedEnvironmentId: containerAppEnv.id
    workloadProfileName: 'Consumption'
    configuration: {
      activeRevisionsMode: 'Single'
      ingress: {
        // "External" means reachable from outside the Container Apps environment. When the environment is
        // internal, that is your virtual network and not the internet. With false, nothing could connect.
        external: true
        targetPort: 8480
        transport: 'http'
        allowInsecure: false
      }
      registries: empty(registryServer)
        ? []
        : [
            {
              server: registryServer
              identity: identity.id
            }
          ]
      secrets: [
        for secret in [
          { name: 'session-secret', vaultName: 'numbat-session-secret' }
          { name: 'entra-client-secret', vaultName: 'numbat-oidc-secret' }
          { name: 'graph-client-secret', vaultName: 'numbat-graph-secret' }
          { name: 'alert-hmac-secret', vaultName: 'numbat-alert-hmac-secret' }
        ]: {
          name: secret.name
          keyVaultUrl: '${keyVaultAccess.outputs.vaultUri}secrets/${secret.vaultName}'
          identity: identity.id
        }
      ]
    }
    template: {
      // Numbat keeps its data in one file, so it runs as one copy. During an upgrade the new version waits for
      // the old one to stop.
      scale: {
        minReplicas: 1
        maxReplicas: 1
      }
      initContainers: [
        {
          name: 'data-folder'
          image: setupImage
          command: ['/bin/sh', '-c', 'chown 65532:65532 /data && chmod 700 /data']
          resources: {
            cpu: json('0.25')
            memory: '0.5Gi'
          }
          volumeMounts: [
            {
              volumeName: 'numbat-data'
              mountPath: '/data'
            }
          ]
        }
      ]
      containers: [
        {
          name: 'numbat-server'
          image: containerImage
          resources: {
            cpu: json('1.0')
            memory: '2Gi'
          }
          env: [
            { name: 'NUMBAT_ADDR', value: ':8480' }
            { name: 'NUMBAT_DB_PATH', value: '/data/numbat.db' }
            { name: 'NUMBAT_DOWNLOADS_DIR', value: '/app/downloads' }
            { name: 'NUMBAT_DEPLOYMENT_REGION', value: location }
            { name: 'NUMBAT_DEMO_MODE', value: 'false' }
            { name: 'NUMBAT_COOKIE_SECURE', value: 'true' }
            // Container Apps ingress is one proxy. Add one for each further proxy, such as Application Gateway.
            { name: 'NUMBAT_PROXY_COUNT', value: '1' }
            { name: 'NUMBAT_ONLINE_FEEDS', value: string(onlineFeeds) }
            { name: 'NUMBAT_ALLOW_ALERT_HTTP', value: 'false' }
            { name: 'NUMBAT_ALLOW_PSA_HTTP', value: 'false' }
            { name: 'NUMBAT_ENTRA_TENANT_ID', value: entraTenantId }
            { name: 'NUMBAT_ENTRA_CLIENT_ID', value: entraClientId }
            { name: 'NUMBAT_ENTRA_REDIRECT_URI', value: redirectUri }
            { name: 'NUMBAT_ENTRA_GROUP_ROLE_MAP', value: entraGroupRoleMap }
            { name: 'NUMBAT_GRAPH_TENANT_ID', value: entraTenantId }
            { name: 'NUMBAT_GRAPH_CLIENT_ID', value: entraClientId }
            { name: 'NUMBAT_SESSION_SECRET', secretRef: 'session-secret' }
            { name: 'NUMBAT_ENTRA_CLIENT_SECRET', secretRef: 'entra-client-secret' }
            { name: 'NUMBAT_GRAPH_CLIENT_SECRET', secretRef: 'graph-client-secret' }
            { name: 'NUMBAT_ALERT_HMAC_SECRET', secretRef: 'alert-hmac-secret' }
          ]
          volumeMounts: [
            {
              volumeName: 'numbat-data'
              mountPath: '/data'
            }
          ]
          probes: [
            {
              type: 'Liveness'
              httpGet: {
                path: '/api/v1/health'
                port: 8480
              }
              initialDelaySeconds: 15
              periodSeconds: 30
            }
            {
              type: 'Readiness'
              httpGet: {
                path: '/api/v1/health'
                port: 8480
              }
              periodSeconds: 10
            }
          ]
        }
      ]
      volumes: [
        {
          name: 'numbat-data'
          storageType: 'NfsAzureFile'
          storageName: envStorage.name
        }
      ]
    }
  }
}

@description('Where to open Numbat, and what to give agents as the server address.')
output serverUrl string = 'https://${appAddress}'

@description('Add this to the Entra ID app registration as a web redirect URI.')
output redirectUri string = redirectUri

output managedIdentityPrincipalId string = identity.properties.principalId
