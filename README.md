# HydroFlow Water Billing System
# PostgreSQL + Node.js deployment

## Run locally

1. Start PostgreSQL 19 (or run `npm run setup:postgres`).
2. Enter the PostgreSQL `postgres` password when prompted.
3. The setup creates the `water_billing_system` database, a dedicated `hydroflow_app` role, and `.env`.
4. Install dependencies:

```bash
npm install
npm start
```

5. Open `http://localhost:5000`.

Database tables are created automatically on startup.

## Deploy to Render

1. Push the project to GitHub.
2. In Render, choose **New +** > **Blueprint** and select the repository.
3. Render creates the free PostgreSQL database and web service from `render.yaml`.
4. Open the generated `*.onrender.com` URL.
5. Set a strong `JWT_SECRET` and `ADMIN_PASSWORD` in the Render environment if needed.

The app uses PostgreSQL for users, meters, bills, payment proofs, privacy terms, and verification status. The browser session storage holds the short-lived authentication token and the active dashboard view; billing and account records are stored in PostgreSQL.
