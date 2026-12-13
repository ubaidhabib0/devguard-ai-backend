# DevGuard AI backend

FastAPI serves the API and processes queued assessments for project source, website configuration, and suspicious URLs. It writes findings and account data to PostgreSQL.

1. Provision PostgreSQL 18 and run the migrations in `devguard-ai-database`.
2. Deploy this service using its Dockerfile or Python 3.10. The container listens on `PORT` when set and otherwise uses port 8000.
3. Set `BACKEND_URL` to this service’s origin in the frontend’s build environment.

| Environment variable | Production value |
| --- | --- |
| `DEVGUARD_ENV` | `production` |
| `PUBLIC_ORIGIN` | Exact HTTPS frontend origin, such as `https://devguard.example.com` |
| `DATABASE_URL` | Private runtime-role URL using `postgresql+psycopg://` and the provider’s TLS settings |
| `JWT_SECRET` | Stable secret generated from at least 32 random bytes |

Use the host’s secrets configuration. For local runs from a PowerShell terminal, first set `$env:DATABASE_URL` to a migrated PostgreSQL development database. With Python 3.10 installed, run:

```powershell
py -3.10 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m uvicorn app.main:app --reload
```

The health check is `/api/v1/health`. The backend’s default local `PUBLIC_ORIGIN` is `http://localhost:3000`. Use a persistent service for the assessment worker and allow DNS plus direct public TCP on ports 80 and 443 for website configuration checks. Configure the hosting network to restrict scanner access to infrastructure addresses.

Optional integrations use `WEB_RISK_API_KEY` for consent-based reputation checks. Stripe uses `STRIPE_SECRET_KEY`, `STRIPE_WEBHOOK_SECRET`, `STRIPE_PRICE_MONTHLY`, and `STRIPE_PRICE_YEARLY`. Register `/api/v1/billing/webhook` on the API host for Checkout, subscription, and invoice events. The recurring USD prices are $5.99/month and $13.90/year. Enable Stripe Customer Portal and validate billing in test mode before opening checkout to users.

Run `python -m unittest discover -s tests -v` for isolated tests. To exercise PostgreSQL, apply the database repository migrations to a **disposable** test database and set `DEVGUARD_TEST_DATABASE_URL` to that database before running the suite. Integration tests create and retain test accounts in that database.
