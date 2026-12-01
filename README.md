# La Grâce Apartments — Backend

Express API backed by PostgreSQL.

## Deploy to Vercel

1. Import this repository into Vercel with the repository root as the project root.
2. Add `DATABASE_URL` with the hosted PostgreSQL connection string.
3. Add `FRONTEND_ORIGIN` with the exact deployed frontend origin, such as `https://your-frontend.vercel.app`.
4. Deploy and verify `https://your-backend.vercel.app/api/health`.

The API initializes its database tables on the first request. Create the first Owner account only after the frontend is ready, and keep sign-up private until then.

Vercel Functions limit request bodies to 4.5 MB. This app's current media endpoints accept uploads up to 5 MB for images and 100 MB for videos, so uploads larger than the function limit require object storage.

## Local development

Copy `.env.example` to `.env`, set the PostgreSQL credentials, then run `npm install` and `npm run dev`. The API listens on `http://localhost:3000`.
