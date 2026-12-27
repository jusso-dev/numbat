// Makes the app's address resolve inside the virtual network. It is a separate module because Azure only
// decides the address once the Container Apps environment exists.

param domain string
param staticIp string
param virtualNetworkId string
param linkName string

resource zone 'Microsoft.Network/privateDnsZones@2024-06-01' = {
  name: domain
  location: 'global'

  resource link 'virtualNetworkLinks' = {
    name: linkName
    location: 'global'
    properties: {
      registrationEnabled: false
      virtualNetwork: {
        id: virtualNetworkId
      }
    }
  }

  resource wildcard 'A' = {
    name: '*'
    properties: {
      ttl: 300
      aRecords: [
        {
          ipv4Address: staticIp
        }
      ]
    }
  }
}
