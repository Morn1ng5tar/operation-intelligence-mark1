# Northstar AI — front-end product demo

## Run the app with its local backend

Install Node.js 24 or newer, then from this folder run:

```powershell
npm start
```

Open `http://127.0.0.1:4173`. The server uses Node built-ins and SQLite; no npm packages are required. The first registration creates a tenant and owner account. Passwords use scrypt hashes, sessions use opaque HttpOnly cookies, and workspace snapshots are isolated by tenant. The SQLite database is created under `backend/data/` and is ignored by Git.

The UI can also be opened as a static local demo, but sign-in and cloud sync require the server. Signed-in workspace edits sync to the local backend. The current backend is a local development foundation, not a hosted production deployment.

## API starter

- `GET /api/health`
- `POST /api/auth/register`, `POST /api/auth/login`, `POST /api/auth/logout`, `GET /api/auth/me`
- `GET /api/workspace`, `PUT /api/workspace`
- `GET /api/audit?limit=30`

The current API stores a tenant-isolated workspace snapshot. It does not yet provide granular resource APIs, invitations, password reset, external integrations, or AI model execution.

## Working UI modules

- **Overview:** client snapshot, workflow and opportunity counts, readiness, activity, and engagement milestones.
- **Workflow assessment:** add and edit process records, owners, systems, time, frequency, and review state.
- **AI opportunities:** create/edit, search, filter, rank, and estimate time saved.
- **Market intelligence:** manage a public-source competitor watchlist and save analyst insight notes.
- **Creative studio:** create/edit campaign concepts, filter by review status, and mark concepts approved or back in review.
- **Automations & calendar:** configure and pause simulated workflow automations; draft meetings and workshops.
- **Partnerships:** maintain a collaboration pipeline, fit rationale, stage, and owner.
- **Profit & BI:** edit illustrative financial values, switch reporting period/currency, view sample trends, and export CSV.
- **Roadmap and delivery:** manage milestones, engagement details, tasks, and completion status.
- **Reports:** export draft assessment and CSV files or open a print dialog.
- **Settings:** manage demo clients, profile, local preferences, and reset the workspace.
- **Search:** search pages and sample clients from the header or with `Ctrl+K` / `⌘K`.

All automation, competitor, financial, and creative data is sample data. No emails are sent, calendar invitations are created, competitor ads are scraped, AI-generated recommendations are produced, or client systems are changed. Human review is expected before any real business decision or external communication.

## Consulting offer represented here

**AI Operations Opportunity Assessment + Pilot Blueprint** — a fixed-scope engagement for one company or business unit.

Suggested deliverables:

1. Current-state workflow map and baseline for agreed processes.
2. Ranked AI opportunity register with value, effort, risk, owner, and assumptions.
3. Data, systems, privacy, security, and change-readiness findings.
4. A 90-day implementation roadmap with dependencies and success measures.
5. One pilot blueprint with architecture, human review points, exceptions, and measurement.
6. Executive readout and team handoff.

Treat $10,000 as a target price for a defined assessment. Define the workflow count, interview count, deliverables, client responsibilities, implementation exclusions, payment terms, and change process in each proposal. Price software implementation and ongoing support separately.

## Production build path

1. Choose the production stack and hosting region with the first design partner.
2. Add authentication, MFA, role-based access, tenant isolation, and auditable user actions.
3. Add a server database, backups, retention/deletion controls, and tested recovery.
4. Define approved data sources, least-privilege connectors, client consent, and data handling terms.
5. Add source-linked recommendations, confidence and assumption fields, and model evaluation.
6. Add approval gates for external messages and changes to client systems.
7. Pilot the consulting workflow with one design partner and compare estimates with measured outcomes.

Do not enter real client confidential information into this prototype.
