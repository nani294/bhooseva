# BhoomiSeva — Smart Land Record Verification Portal

- `frontend/` — static HTML/CSS/JS (served by Vercel)
- `backend/` — Express + MongoDB API (runs on Vercel as a serverless function via `api/index.js`)
- Uploaded documents and generated certificate PDFs are stored in MongoDB.

## Deploy (Vercel + MongoDB Atlas)
1. Create a free MongoDB Atlas cluster, a database user, and allow network access `0.0.0.0/0`.
2. Push this repo to GitHub, import it in Vercel (root directory = repo root, no build command).
3. Add env vars in Vercel: `MONGODB_URI`, `JWT_SECRET`, `NODE_ENV=production`.
4. From your computer, seed demo data / create admin once: `cd backend && npm install && MONGODB_URI=... npm run seed`.

## Local development
```bash
cd backend && npm install && cp ../.env.example .env   # edit values
npm run dev                      # API on http://localhost:5000
cd ../frontend && npx serve .    # site on http://localhost:3000
```
