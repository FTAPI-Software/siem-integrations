metadata description = 'FTAPI SecuTransfer audit events into Microsoft Sentinel: custom table, DCE, DCR, CCF RestApiPoller, FTAPIAudit function, analytics rule and workbook templates.'

@description('Name of the existing Log Analytics workspace with Microsoft Sentinel enabled, in this resource group.')
param workspaceName string

@description('Base URL of the SecuTransfer instance, e.g. https://example.secutransfer.de')
param secuTransferUrl string

@secure()
@description('SIEM feed token, created in SecuTransfer administration.')
param apiKey string

@description('Email domains of your own organisation, comma-separated (e.g. example.com, example.de). Seeds the FtapiInternalDomains watchlist: SecuTransfer downloads by any other domain count as external. Empty: no watchlist, the domains that sent SecuMails are used.')
param internalDomains string = ''

@description('Region of the workspace. The DCE and DCR must be in the same region as the workspace.')
param location string = resourceGroup().location

@description('Override only to adopt resources that already exist under other names.')
param dataCollectionEndpointName string = 'dce-ftapi-secutransfer'
param dataCollectionRuleName string = 'dcr-ftapi-secutransfer'
param connectorDefinitionName string = 'FtapiSecuTransferConnector'
param connectorName string = 'FtapiSecuTransferPoller'
param functionName string = 'ftapiaudit'

var tableName = 'FTAPIAudit_CL'
var internalDomainList = filter(map(split(internalDomains, ','), d => toLower(trim(d))), d => !empty(d))
var streamName = 'Custom-${tableName}'

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

// Schema only: on a Defender-managed workspace a table PUT carrying plan or retention is rejected.
resource table 'Microsoft.OperationalInsights/workspaces/tables@2022-10-01' = {
  parent: workspace
  name: tableName
  properties: {
    schema: {
      name: tableName
      columns: loadJsonContent('content/table-columns.json')
    }
  }
}

resource dce 'Microsoft.Insights/dataCollectionEndpoints@2023-03-11' = {
  name: dataCollectionEndpointName
  location: location
  properties: {
    networkAcls: {
      publicNetworkAccess: 'Enabled'
    }
  }
}

resource dcr 'Microsoft.Insights/dataCollectionRules@2023-03-11' = {
  name: dataCollectionRuleName
  location: location
  dependsOn: [table]
  properties: {
    dataCollectionEndpointId: dce.id
    streamDeclarations: {
      '${streamName}': {
        columns: loadJsonContent('content/stream-columns.json')
      }
    }
    destinations: {
      logAnalytics: [
        {
          name: 'workspace'
          workspaceResourceId: workspace.id
        }
      ]
    }
    dataFlows: [
      {
        streams: [streamName]
        destinations: ['workspace']
        outputStream: streamName
        transformKql: trim(loadTextContent('content/dcr-transform.kql'))
      }
    ]
  }
}

resource connectorDefinition 'Microsoft.SecurityInsights/dataConnectorDefinitions@2024-09-01' = {
  scope: workspace
  name: connectorDefinitionName
  kind: 'Customizable'
  properties: {
    connectorUiConfig: union(loadJsonContent('content/connector-ui.json'), { id: connectorDefinitionName })
  }
}

resource poller 'Microsoft.SecurityInsights/dataConnectors@2024-09-01' = {
  scope: workspace
  name: connectorName
  kind: 'RestApiPoller'
  properties: {
    connectorDefinitionName: connectorDefinition.name
    isActive: true
    dataType: tableName
    dcrConfig: {
      dataCollectionEndpoint: dce.properties.logsIngestion.endpoint
      dataCollectionRuleImmutableId: dcr.properties.immutableId
      streamName: streamName
    }
    auth: {
      type: 'APIKey'
      apiKeyName: 'Authorization'
      apiKeyIdentifier: 'Bearer'
      apiKey: apiKey
    }
    request: {
      apiEndpoint: '${secuTransferUrl}/siem/v1/audit-events'
      httpMethod: 'GET'
      headers: {
        Accept: 'application/json'
      }
      queryWindowInMin: 5
      startTimeAttributeName: 'from'
      endTimeAttributeName: 'to'
      retryCount: 3
      timeoutInSeconds: 60
    }
    paging: {
      pagingType: 'PersistentToken'
      // Accepted by the API and documented in the CCF reference, but missing from the Bicep types.
      #disable-next-line BCP037
      nextPageParaName: 'cursor'
      #disable-next-line BCP037
      nextPageTokenJsonPath: '$.nextCursor'
      pageSize: 1000
      pageSizeParameterName: 'limit'
    }
    response: {
      eventsJsonPaths: ['$.events']
      format: 'json'
    }
  }
}

resource auditFunction 'Microsoft.OperationalInsights/workspaces/savedSearches@2020-08-01' = {
  parent: workspace
  name: functionName
  dependsOn: [table]
  properties: {
    category: 'FTAPI SecuTransfer'
    displayName: 'FTAPIAudit'
    functionAlias: 'FTAPIAudit'
    version: 2
    query: loadTextContent('content/FTAPIAudit.kql')
  }
}

// A local watchlist needs at least one row, so it exists only when the form named a domain. A redeploy
// upserts these rows: rows the customer added in Sentinel stay, a listed row they deleted returns.
resource internalDomainsWatchlist 'Microsoft.SecurityInsights/watchlists@2024-09-01' = if (!empty(internalDomainList)) {
  scope: workspace
  name: 'FtapiInternalDomains'
  properties: {
    displayName: 'FTAPI SecuTransfer internal domains'
    description: 'Email domains of your own organisation, one per row (e.g. example.com). SecuTransfer downloads by any other domain count as external. While this list is empty, the domains that sent SecuMails are used.'
    provider: 'FTAPI Software GmbH'
    source: 'FtapiInternalDomains.csv'
    sourceType: 'Local'
    itemsSearchKey: 'Domain'
    contentType: 'text/csv'
    numberOfLinesToSkip: 0
    rawContent: 'Domain\r\n${join(internalDomainList, '\r\n')}\r\n'
  }
}

// Rule and workbook templates: customers enable rules and save the workbook as their own copies.
module contentPackage 'content-package.bicep' = {
  name: 'ftapi-secutransfer-content'
  dependsOn: [auditFunction]
  params: {
    workspaceName: workspaceName
    location: location
    connectorDefinitionName: connectorDefinition.name
  }
}

output pollerName string = poller.name
output dataCollectionRuleImmutableId string = dcr.properties.immutableId
