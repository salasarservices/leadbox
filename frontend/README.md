# LeadBox web app

React + TypeScript (Vite). Glass and gradient design in Inter; tokens are in `src/styles.css` (from `design/mockups`).

## Run locally
1. API (from `backend/`, with the usual `LEADBOX_*` settings): `LEADBOX_API_PREFIX=/api uvicorn app.server:server --port 8000`
2. Web app (from `frontend/`): `npm install`, then `npm run dev`, and open http://localhost:5173 (it forwards `/api` to port 8000).

## Checks
`npm run typecheck`, `npm test`, `npm run build`. In production the built files are served by the API container itself
(one address, so sign-in cookies stay same-site).

## Built so far
Sign in (with authenticator code), accept invitation, authenticator set-up, app shell, dashboard.
Still to build from the mock-ups: pipeline board, leads list and side panel, lead record, Users, Audit log, Archive.
