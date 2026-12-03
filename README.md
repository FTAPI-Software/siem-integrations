# FTAPI SecuTransfer SIEM integrations

Connectors that bring the audit trail of [FTAPI SecuTransfer](https://www.ftapi.com) into your
SIEM: logins and failed logins, administration and account changes, access denials,
impersonation, SecuMail deliveries and downloads, SecuRoom file activity and malware scan results.

Every connector reads the same SecuTransfer SIEM feed (`GET /siem/v1/audit-events`), a
token-protected pull API that returns events in order and resumes from a cursor. Nothing is
pushed out of SecuTransfer; the SIEM collects at its own pace.

| SIEM | Folder | What you get |
|---|---|---|
| Microsoft Sentinel | [`sentinel/`](sentinel/) | Data connector, `FTAPIAudit` function, 11 analytics rule templates, workbook template, watchlist for internal domains |

More SIEMs will follow in their own folders.

## Before you start

You need, on the SecuTransfer side:

- a SecuTransfer instance with the SIEM feed available. If you do not see the SIEM settings in
  the administration, contact FTAPI support.
- a **SIEM feed token**, created by a system administrator in the SecuTransfer administration
  (SIEM / log settings). It is shown only once; keep it ready for the installation.

The token grants read access to your audit trail. Enter it only in the installation form or your
own shell, never in a file or a ticket.

## Install

Pick the connector for your SIEM and follow its README:

- [Microsoft Sentinel](sentinel/README.md)

## Data protection

Audit events contain personal data of your users: email addresses, IP addresses and file names.
Your SIEM fetches them directly from your SecuTransfer instance; no other service sits in
between. Set the retention in your SIEM according to your own data protection rules.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

[MIT](LICENSE)
