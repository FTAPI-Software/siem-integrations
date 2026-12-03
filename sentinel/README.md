# FTAPI SecuTransfer for Microsoft Sentinel

Brings the SecuTransfer audit trail into Microsoft Sentinel. A codeless connector polls your
SecuTransfer SIEM feed every 5 minutes and writes the events to the `FTAPIAudit_CL` table. On top
of that you get analytics rule and workbook templates for the security-relevant events.

[![Deploy to Azure](https://aka.ms/deploytoazurebutton)](https://portal.azure.com/#create/Microsoft.Template/uri/https%3A%2F%2Fraw.githubusercontent.com%2FFTAPI-Software%2Fsiem-integrations%2Fmain%2Fsentinel%2Fazuredeploy.json/createUIDefinitionUri/https%3A%2F%2Fraw.githubusercontent.com%2FFTAPI-Software%2Fsiem-integrations%2Fmain%2Fsentinel%2FcreateUiDefinition.json)

## What gets installed

Everything goes into the resource group of your Sentinel workspace.

| Resource | Name | Purpose |
|---|---|---|
| Custom table | `FTAPIAudit_CL` | Raw audit events |
| Data collection endpoint and rule | `dce-ftapi-secutransfer`, `dcr-ftapi-secutransfer` | Ingestion into the table |
| Data connector | *FTAPI SecuTransfer Audit Events* | Polls the SIEM feed every 5 minutes |
| Function | `FTAPIAudit` | The events to query: duplicates removed, severity added |
| Watchlist | `FtapiInternalDomains` | Your own email domains (only if you enter some) |
| Solution package | *FTAPI SecuTransfer* | 11 analytics rule templates and the workbook template |

No rule is active and no workbook exists after the installation. You choose which ones to create
(see [After the installation](#after-the-installation)).

## Requirements

- A Log Analytics workspace with Microsoft Sentinel enabled.
- **Contributor** (or Owner) on the workspace's resource group.
- The URL of your SecuTransfer instance and a SIEM feed token
  (see [Before you start](../README.md#before-you-start)).

## Install

### With the Deploy to Azure button

1. Click **Deploy to Azure** above and sign in.
2. Choose the subscription and the resource group of your Sentinel workspace.
3. Fill in the form:

   | Field | Example | Notes |
   |---|---|---|
   | Microsoft Sentinel workspace | | The region is taken from the workspace. |
   | SecuTransfer URL | `https://example.secutransfer.de` | `https://` and the host name, no path. |
   | Internal email domains | `example.com, example.de` | Optional, but recommended: decides which downloads count as external. |
   | SIEM feed token | | Stored in the connector only; Azure does not show it again. |

4. **Review + create.**

### With the Azure CLI

```bash
az deployment group create \
  --resource-group <resource-group> \
  --template-uri https://raw.githubusercontent.com/FTAPI-Software/siem-integrations/main/sentinel/azuredeploy.json \
  --parameters workspaceName=<workspace> secuTransferUrl=https://example.secutransfer.de \
               internalDomains="example.com, example.de"
```

The CLI asks for `apiKey` (the SIEM feed token) without echoing it. Do not pass the token on the
command line; it would end up in your shell history.

### Check that events arrive

The first events appear within about 10 minutes, provided something happened in SecuTransfer
(for example a login). In Sentinel → Logs:

```kusto
FTAPIAudit
| where TimeGenerated > ago(1h)
| summarize Events = count() by EventType
```

If nothing arrives, open Sentinel → Data connectors → *FTAPI SecuTransfer Audit Events*, or query
`SentinelHealth | where SentinelResourceName has "FtapiSecuTransfer"` for failed polls:

- `401`: the token is wrong or was revoked. Create a new one and run the installation again.
- `404`: the SIEM feed is not set up in SecuTransfer, or the URL points to the wrong instance.

## After the installation

### Create the rules you want

Sentinel → Analytics → Rule templates, filter on *FTAPI SecuTransfer*, open a template and choose
**Create rule**. Thresholds are the `let` lines at the top of each query; frequency, severity,
incident grouping and suppression are set in the wizard.

| Rule | Severity | Fires on |
|---|---|---|
| Many failed logins from one IP address | Medium | ≥ 10 failed logins from one IP within 1 h |
| Many failed logins for one account | Medium | ≥ 10 failed logins for one account within 1 h |
| Successful login after repeated failures | High | A login after ≥ 5 wrong passwords within 15 min |
| Account locked | Medium | Every account lockout |
| Administrator impersonated a user | High | Impersonation started or refused |
| Second factor reset or password reset limit reached | Medium | Possible account takeover |
| API client credentials changed | Medium | Provisioning credentials created, renewed or removed |
| TLS certificate changed or licence update rejected | Medium | Changes to the server's trust settings |
| SIEM feed token rejected | Medium | Calls to the feed with a wrong or revoked token |
| Malware found in uploaded content | High | The malware scanner found a virus |
| Large download volume to one external domain | Medium | ≥ 50 files or ≥ 500 MB to one external domain within 1 h |

Failed logins that only still need the second factor do not count as failures.

### Save the workbook

Sentinel → Workbooks → Templates → *FTAPI SecuTransfer Governance* → **Save**. It shows a
security overview by severity, authentication, admin and configuration changes, access denials
and impersonation, data movement including external downloads, malware scans and the health of
the feed.

### Maintain your internal domains

A download counts as **external** when the recipient's email domain is not one of yours. Your
domains are kept in the watchlist *FTAPI SecuTransfer internal domains*
(Sentinel → Watchlists → Update watchlist): one domain per row, exact match, so list subdomains
separately.

If you entered no domains during the installation, no watchlist exists. The rule and workbook
then treat every domain that sent a SecuMail or changed the configuration as internal. That
guess misses domains that only receive, and treats external partners who reply as internal.
Enter your domains by running the installation again, or create the watchlist yourself with the
alias `FtapiInternalDomains` and a column `Domain`.

## Updates

Install a new version the same way as the first one, with the same values. What happens:

| Item | On a new installation run |
|---|---|
| Connector, table, `FTAPIAudit` function | Updated immediately |
| Watchlist | The domains from the form are added again; domains you added in Sentinel stay |
| Rule and workbook templates | Updated |
| Rules and workbooks you created | **Unchanged** until you take the update |

Sentinel marks rules and workbooks whose template has a newer version with **Update available**.
Taking the update replaces your copy with the template:

- **Rules:** query, description and name are replaced; thresholds you changed must be set again.
  Whether the rule is enabled stays as it was.
- **Workbooks:** the saved workbook is replaced by a new one with the same name; panels you added
  are lost and links to the old workbook stop working. Clone the workbook first if you have
  customised it.

### Change the token or the SecuTransfer URL

Run the installation again with the new values. Azure never returns the stored token, so it must
be entered each time.

## Data reference

Query **`FTAPIAudit`**, not the table: the connector delivers at least once, so the table can hold
the same event twice, and the function keeps one row per `EventId`.

| Column | Meaning |
|---|---|
| `TimeGenerated` | When the event happened in SecuTransfer |
| `EventType` | `DOMAIN.NAME`, e.g. `AUTHENTICATION.USER_LOGIN_FAILED`; also split into `EventDomain` and `EventName` |
| `Severity`, `Category` | Our classification: `High`, `Medium` or `Informational` (function only) |
| `User` | Who acted; for failed logins, the account that was tried (function only) |
| `ActorKind` | `USER`, `UNAUTHENTICATED` or `SYSTEM` |
| `ActorIpAddress`, `ActorUserAgent`, `ActorClient` | Where the request came from |
| `ActorImpersonatorId` | Set when an administrator acted as this user |
| `Details` | Event-specific fields, e.g. `AFFECTED_ACCOUNT`, `FILE_SIZE`, `RECIPIENT`, `CHANGES` |
| `EventId`, `Sequence` | Unique id and gap-free sequence number of the event |
| `OccurredAt`, `RecordedAt`, `IngestedAt` | Event time, time SecuTransfer recorded it, time it reached Sentinel |

### Good to know

- **Defender-managed workspaces:** the table's retention cannot be set by the template; set it in
  Microsoft Defender.
- **Gaps:** `Sequence` has no gaps on the SecuTransfer side. The workbook's *Feed health* section
  lists missing sequence numbers, if any.
- **Temporary errors** (for example `503` while SecuTransfer restarts) are retried by Sentinel
  after a few minutes, and the connector continues from where it stopped. *Feed health* in the
  workbook shows whether any sequence numbers are missing.

## Uninstall

Delete, in the workspace's resource group: the data connector and its definition (Sentinel → Data
connectors), the data collection rule and endpoint, the solution *FTAPI SecuTransfer* with its templates
(Sentinel → Content hub),
the `FTAPIAudit` function, the `FtapiInternalDomains` watchlist, and any rules and workbooks you
created from the templates. Delete the `FTAPIAudit_CL` table last; it holds the collected events.
Finally revoke the SIEM feed token in SecuTransfer.
