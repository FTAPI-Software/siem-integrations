# siem-integrations

SIEM connectors for the SecuTransfer SIEM feed (`GET /siem/v1/audit-events`). The feed's
contract is defined by SecuTransfer; never change or work around it from here.
See [CONTRIBUTING.md](CONTRIBUTING.md) for layout, tasks and conventions.

- Edit `sentinel/main.bicep`, `sentinel/content-package.bicep` and `sentinel/content/*`, then
  `mise run sentinel:build`. Never hand-edit `sentinel/azuredeploy.json`.
- `mise run verify` before committing.
- Never put a feed token, a real feed response or real event data (emails, IPs, names)
  in this repo or in the transcript. Samples are synthetic.
- Writes to Azure (`sentinel:deploy --apply`, any `az` create/update/delete) only after the
  developer confirms.
- Table changes must stay schema-only: Defender-managed workspaces reject plan/retention.
- `FTAPIAudit` may only gain columns; bump template versions on every rule or workbook change.
