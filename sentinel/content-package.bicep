metadata description = 'Sentinel solution package: analytics rule templates and the workbook template. Customers enable rules and save the workbook from their templates, so a redeploy never overwrites their copies.'

@description('Name of the existing Log Analytics workspace with Microsoft Sentinel enabled, in this resource group.')
param workspaceName string

@description('Region of the workspace.')
param location string = resourceGroup().location

@description('Connector definition the rules depend on.')
param connectorDefinitionName string = 'FtapiSecuTransferConnector'

// The Bicep types for contentPackages/contentTemplates lag behind the API: Content Hub's generated
// templates send contentProductId, id, packageVersion and description, which the types reject.
#disable-diagnostics BCP037

// Content Hub keys installed content by these ids. Keep them stable; bump the versions instead.
var solutionId = 'ftapi.azure-sentinel-solution-secutransfer'
var solutionName = 'FTAPI SecuTransfer'
var solutionVersion = '1.0.0'
var workbookContentId = 'FtapiSecuTransferWorkbook'
var workbookVersion = '1.0.0'

var source = {
  kind: 'Solution'
  name: solutionName
  sourceId: solutionId
}
var author = {
  name: 'FTAPI Software GmbH'
}
var support = {
  name: 'FTAPI Software GmbH'
  tier: 'Partner'
  link: 'https://www.ftapi.com'
}
var connectorDependency = {
  kind: 'DataConnector'
  contentId: connectorDefinitionName
}

// Rule files keep the Azure-Sentinel YAML layout, so they move into a Content Hub solution as is.
var rules = [
  loadYamlContent('content/analytic-rules/FailedLoginsFromOneIp.yaml')
  loadYamlContent('content/analytic-rules/FailedLoginsForOneAccount.yaml')
  loadYamlContent('content/analytic-rules/LoginAfterFailures.yaml')
  loadYamlContent('content/analytic-rules/AccountLocked.yaml')
  loadYamlContent('content/analytic-rules/AccountRecovery.yaml')
  loadYamlContent('content/analytic-rules/Impersonation.yaml')
  loadYamlContent('content/analytic-rules/ApiCredentials.yaml')
  loadYamlContent('content/analytic-rules/PlatformTrust.yaml')
  loadYamlContent('content/analytic-rules/SiemTokenRejected.yaml')
  loadYamlContent('content/analytic-rules/MalwareFound.yaml')
  loadYamlContent('content/analytic-rules/ExternalDownloadVolume.yaml')
]

var triggerOperators = {
  gt: 'GreaterThan'
  lt: 'LessThan'
  eq: 'Equal'
  ne: 'NotEqual'
}

@description('Azure-Sentinel YAML durations (1h, 14d) to ISO 8601 (PT1H, P14D).')
func isoDuration(d string) string => endsWith(d, 'd') ? 'P${toUpper(d)}' : 'PT${toUpper(d)}'

func productId(solution string, kind string, abbreviation string, contentId string, version string) string =>
  '${take(solution, 50)}-${abbreviation}-${uniqueString('${solution}-${kind}-${contentId}-${version}')}'

resource workspace 'Microsoft.OperationalInsights/workspaces@2023-09-01' existing = {
  name: workspaceName
}

resource contentPackage 'Microsoft.SecurityInsights/contentPackages@2023-04-01-preview' = {
  scope: workspace
  name: solutionId
  properties: {
    version: solutionVersion
    kind: 'Solution'
    contentSchemaVersion: '3.0.0'
    displayName: solutionName
    publisherDisplayName: 'FTAPI Software GmbH'
    contentKind: 'Solution'
    contentProductId: productId(solutionId, 'Solution', 'sl', solutionId, solutionVersion)
    id: productId(solutionId, 'Solution', 'sl', solutionId, solutionVersion)
    contentId: solutionId
    parentId: solutionId
    source: source
    author: author
    support: support
    dependencies: {
      operator: 'AND'
      criteria: concat(
        map(rules, r => { kind: 'AnalyticsRule', contentId: r.id, version: r.version }),
        [{ kind: 'Workbook', contentId: workbookContentId, version: workbookVersion }]
      )
    }
    firstPublishDate: '2026-12-03'
    providers: ['FTAPI']
    categories: {
      domains: ['Security - Information Protection', 'Compliance']
    }
  }
}

resource ruleTemplates 'Microsoft.SecurityInsights/contentTemplates@2023-04-01-preview' = [
  for r in rules: {
    scope: workspace
    name: '${workspaceName}-ar-${uniqueString(r.id)}'
    dependsOn: [contentPackage]
    properties: {
      description: '${r.name} Analytics Rule with template version ${r.version}'
      packageKind: 'Solution'
      packageVersion: solutionVersion
      packageName: solutionName
      packageId: solutionId
      contentSchemaVersion: '3.0.0'
      contentId: r.id
      contentKind: 'AnalyticsRule'
      displayName: r.name
      contentProductId: productId(solutionId, 'AnalyticsRule', 'ar', r.id, r.version)
      id: productId(solutionId, 'AnalyticsRule', 'ar', r.id, r.version)
      version: r.version
      source: source
      author: author
      support: support
      mainTemplate: {
        '$schema': 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#'
        contentVersion: r.version
        parameters: {}
        variables: {}
        resources: [
          {
            type: 'Microsoft.SecurityInsights/AlertRuleTemplates'
            name: r.id
            apiVersion: '2023-02-01-preview'
            kind: 'Scheduled'
            location: location
            properties: {
              displayName: r.name
              description: r.description
              severity: r.severity
              enabled: false
              status: 'Available'
              query: r.query
              queryFrequency: isoDuration(r.queryFrequency)
              queryPeriod: isoDuration(r.queryPeriod)
              triggerOperator: triggerOperators[r.triggerOperator]
              triggerThreshold: r.triggerThreshold
              suppressionDuration: 'PT1H'
              suppressionEnabled: false
              requiredDataConnectors: [
                {
                  connectorId: connectorDefinitionName
                  dataTypes: ['FTAPIAudit_CL']
                }
              ]
              tactics: r.tactics
              techniques: r.relevantTechniques
              entityMappings: r.entityMappings
              customDetails: r.?customDetails
              alertDetailsOverride: r.alertDetailsOverride
              eventGroupingSettings: r.eventGroupingSettings
            }
          }
          {
            type: 'Microsoft.OperationalInsights/workspaces/providers/metadata'
            apiVersion: '2022-01-01-preview'
            name: '${workspaceName}/Microsoft.SecurityInsights/AnalyticsRule-${r.id}'
            properties: {
              description: '${solutionName} Analytics Rule'
              parentId: resourceId('Microsoft.SecurityInsights/AlertRuleTemplates', r.id)
              contentId: r.id
              kind: 'AnalyticsRule'
              version: r.version
              source: source
              author: author
              support: support
            }
          }
        ]
      }
    }
  }
]

resource workbookTemplate 'Microsoft.SecurityInsights/contentTemplates@2023-04-01-preview' = {
  scope: workspace
  name: '${workspaceName}-wb-${uniqueString(workbookContentId)}'
  dependsOn: [contentPackage]
  properties: {
    description: '${solutionName} Workbook with template version ${workbookVersion}'
    packageKind: 'Solution'
    packageVersion: solutionVersion
    packageName: solutionName
    packageId: solutionId
    contentSchemaVersion: '3.0.0'
    contentId: workbookContentId
    contentKind: 'Workbook'
    displayName: 'FTAPI SecuTransfer Governance'
    contentProductId: productId(solutionId, 'Workbook', 'wb', workbookContentId, workbookVersion)
    id: productId(solutionId, 'Workbook', 'wb', workbookContentId, workbookVersion)
    version: workbookVersion
    source: source
    author: author
    support: support
    mainTemplate: {
      '$schema': 'https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#'
      contentVersion: workbookVersion
      parameters: {}
      variables: {}
      resources: [
        {
          type: 'Microsoft.Insights/workbooks'
          name: workbookContentId
          location: location
          kind: 'shared'
          apiVersion: '2021-08-01'
          metadata: {
            description: 'Security overview of SecuTransfer: severity-ranked events, authentication, admin changes, access denied and impersonation, external downloads, malware scans and feed health.'
          }
          properties: {
            displayName: 'FTAPI SecuTransfer Governance'
            serializedData: string(union(loadJsonContent('content/workbook.json'), { fallbackResourceIds: [workspace.id] }))
            version: '1.0'
            sourceId: workspace.id
            category: 'sentinel'
          }
        }
        {
          type: 'Microsoft.OperationalInsights/workspaces/providers/metadata'
          apiVersion: '2022-01-01-preview'
          name: '${workspaceName}/Microsoft.SecurityInsights/Workbook-${workbookContentId}'
          properties: {
            description: 'Security overview of SecuTransfer audit events.'
            parentId: resourceId('Microsoft.Insights/workbooks', workbookContentId)
            contentId: workbookContentId
            kind: 'Workbook'
            version: workbookVersion
            source: source
            author: author
            support: support
            dependencies: {
              operator: 'AND'
              criteria: [
                { contentId: 'FTAPIAudit_CL', kind: 'DataType' }
                connectorDependency
              ]
            }
          }
        }
      ]
    }
  }
}

output ruleTemplateCount int = length(rules)
