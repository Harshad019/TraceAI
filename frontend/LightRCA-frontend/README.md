# LightRCA Frontend

A standalone developer incident-investigation console for LightRCA. It starts with realistic mock data and has one API adapter for the FastAPI RCA endpoints.

## Folder structure

```
lightrca-frontend/
├── src/
│   ├── components/        # Reusable UI pieces
│   ├── data/mockIncidents.js
│   ├── services/api.js    # All backend integration is isolated here
│   ├── App.jsx
│   ├── main.jsx
│   └── styles.css
├── .env.example
├── index.html
└── package.json
```

## Run locally

1. Install [Node.js LTS](https://nodejs.org/) (version 20 or later).
2. Open a terminal in this folder.
3. Set `LIGHTRCA_HTTPS_CERT_FILE` and `LIGHTRCA_HTTPS_KEY_FILE` in the terminal to absolute paths for the trusted localhost PEM files outside this repository.
4. Run `npm ci`.
5. Run `npm run dev`.
6. Open `https://localhost:5173`. Vite refuses to start without both TLS files and does not fall back to HTTP.

## Connect to FastAPI

1. Set process variables `VITE_USE_MOCK_DATA=false` and `VITE_API_BASE_URL=https://localhost:8000` in the Vite terminal. Vite is configured with `envDir:false` and does not load `.env` files.
2. The header labels the default demonstration dataset as **Demo data** and configured live mode as **API mode**.
3. `VITE_INCIDENT_REFRESH_MS` controls polling (default `30000`; values below `5000` use the default).
4. Confirm the backend allows the exact HTTPS Vite origin. Restart Vite after changing process variables.

The adapter calls the incident list and detail endpoints:

- `GET /incidents`
- `GET /incidents/{id}`

The detail response includes RCA, evidence, timeline, and correlated CPU/memory samples. A failed periodic refresh displays a warning and keeps the last successfully loaded detail; an incident that disappears from the refreshed list is deselected. An empty metrics list means no correlated samples were returned, not that the service was healthy.

Build a production bundle with `npm run build`. The generated `dist/` folder can be hosted by any static web server.
