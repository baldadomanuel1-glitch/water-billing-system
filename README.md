# HydroFlow Water Billing System
# PostgreSQL + Node.js deployment

## Run locally

1. Create a PostgreSQL database.
2. Copy `.env.example` to `.env` and set `DATABASE_URL`, `JWT_SECRET`, and admin credentials.
3. Install dependencies:

```bash
npm install
npm start
```

4. Open `http://localhost:5000`.

Database tables are created automatically on startup.

## Deploy to Render

1. Push the project to GitHub.
2. In Render, choose **New +** > **Blueprint** and select the repository.
3. Render creates the free PostgreSQL database and web service from `render.yaml`.
4. Open the generated `*.onrender.com` URL.
5. Set a strong `JWT_SECRET` and `ADMIN_PASSWORD` in the Render environment if needed.

The app uses PostgreSQL for users, meters, bills, payment proofs, privacy terms, and verification status. Browser local storage and session storage are not used.
