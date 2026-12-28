# Sigegn Co on Netlify

Static site (`public/`) plus one Netlify Function (`netlify/functions/api.mjs`).
Data (accounts, jobs, bids, contractor profiles) is stored in Netlify Blobs, so there is no separate database to set up.

## Deploy
1. Push this folder to a GitHub repo, then in Netlify choose Add new site > Import an existing project and pick the repo.
   (Or use the CLI: `npm i -g netlify-cli`, then `netlify deploy --prod`.)
   Dragging the folder into Netlify Drop will NOT work: it does not build functions.
2. Site settings > Environment variables: add `AUTH_SECRET` with a long random value
   (for example the output of `openssl rand -hex 32`). Redeploy.
3. Open the site, create an account, and post a job.

## Notes
- Passwords are hashed with scrypt; sessions are signed tokens valid for 30 days.
- Payments are not connected. The fee split is shown but no money moves.
- Add rate limiting, email verification and a payment provider (e.g. Stripe) before launch.
