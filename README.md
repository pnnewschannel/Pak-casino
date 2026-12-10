# PAK CASINO — Online demo platform

This is a **virtual-money-only** casino-style game demo. It has mobile/password registration, a persistent SQLite database, server-side sessions, an admin role, virtual PKR balance controls, demo deposit/withdrawal requests, transaction history, and simple non-wagering game previews.

There is no real-money deposit, payout, payment gateway, cash prize, or real-money wagering.

## Run locally

1. Install Node.js 20+.
2. Extract this folder.
3. In this folder, copy `.env.example` to `.env`.
4. Change `SESSION_SECRET`, `ADMIN_MOBILE`, and `ADMIN_PASSWORD`. Use a unique admin password of at least 12 characters.
5. Install dependencies and start:

```bash
npm install
npm start
```

6. Open `http://localhost:3000`.

The first admin account is created from `ADMIN_MOBILE` and `ADMIN_PASSWORD` when the server starts for the first time. Admin login uses the same login page as users. The admin panel button is visible after login; only the seeded admin can access it.

## Deploy online

Deploy this folder to a Node.js host that supports persistent disk storage. Set the four environment variables from `.env.example` in the host dashboard. Use HTTPS and ensure the `data/` directory is on persistent storage; otherwise SQLite user data may be lost on redeploy. Do not commit `.env` or database files.

Before public launch, configure backups, monitoring, a persistent volume, HTTPS, and a strong unique session secret/admin password. Review local laws and platform terms. This starter is a demo prototype, not a certified production service.

## Admin functions

- View users, virtual balances, pending requests, and recent transactions.
- Add, subtract, or reset a user's virtual balance.
- Block/unblock users.
- Approve/reject demo credit and withdrawal requests.
- Approved demo withdrawals subtract virtual credits only; no money is transferred.

## Security notes

Passwords are hashed with bcrypt. Sessions are stored in SQLite and use HttpOnly/SameSite cookies. Helmet headers and rate limiting on authentication endpoints are enabled. This is a starter application: before public use, arrange an independent security review and add CSRF protection, audit/backup procedures, and operational monitoring appropriate to your hosting environment.
