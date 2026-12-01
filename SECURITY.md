# Security Policy

## Reporting a Vulnerability

Because `msx` connects to Microsoft 365 tenants via delegated Microsoft Entra, Intune, and Defender for Endpoint permissions, please report security issues privately rather than opening a public GitHub issue.

- **Preferred:** Use [GitHub Private Vulnerability Reporting](https://github.com/vsletten/msx/security/advisories/new) on this repository.
- **What to include:** A clear description of the issue, reproduction steps or a minimal proof of concept, affected components, and potential impact.
- **Please do not include** real tenant IDs, client secrets, access/refresh tokens, encryption keys, or live customer data in your report.

I aim to acknowledge reports within a few business days and coordinate a fix before public disclosure.

## Scope & Security Model

Areas of particular interest include:

- **Plan approval and execution lifecycle:** Any way to bypass dry-run, named approval, standing-grant bounds, or execute-before-approve guards.
- **Delegated authentication and authorization:** Proxy identity header handling (`MSX_AUTH_PROVIDER=proxy`), Entra role enforcement (`MSX.Viewer`, `MSX.Operator`, `MSX.Approver`, `MSX.Admin`), token vault sealing (`MSX_TOKEN_ENC_KEY`), and hosted MCP Entra bearer/OBO validation.
- **Upstream request safety:** OData filter/path injection against Microsoft Graph or Defender APIs, or SSRF bypasses on notification webhooks and report export downloads.
- **Secret handling:** Leakage of tokens, client secrets, or signed blob URLs into logs, audit records, or API responses.

Deployment hardening requirements (including stripping client-supplied identity headers at your reverse proxy) are documented in [`docs/hosting.md`](docs/hosting.md).
