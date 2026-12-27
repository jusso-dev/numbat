using './main.bicep'

param location = 'australiaeast'
param environmentName = 'numbat-prod'
param containerImage = 'ghcr.io/jusso-dev/numbat:1.0.0'
param entraTenantId = '00000000-0000-0000-0000-000000000000'
param entraClientId = '00000000-0000-0000-0000-000000000000'
param entraGroupRoleMap = '00000000-0000-0000-0000-000000000000=admin'
param keyVaultName = 'your-key-vault'

// To use a subnet you already have:
// param infrastructureSubnetId = '/subscriptions/.../virtualNetworks/.../subnets/...'
