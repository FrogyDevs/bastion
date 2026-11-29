# Deployment

```bash
cp deploy/.env.example deploy/.env    # then set POSTGRES_PASSWORD
docker compose -f deploy/docker-compose.yml up -d --build
docker compose -f deploy/docker-compose.yml ps    # all services should be healthy
```

- API: http://127.0.0.1:8000/health and http://127.0.0.1:8000/ready
- UI: http://127.0.0.1:8080

Ports bind to localhost only. HTTPS via a reverse proxy comes in WP-26.
If a required variable is missing, compose (or the api/worker process) stops
with a message naming it.
