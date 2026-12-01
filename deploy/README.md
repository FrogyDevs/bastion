# Deployment

```bash
cp deploy/.env.example deploy/.env    # then set the passwords, PUBLIC_URL, RECEIVER_HOST
scripts/gen-master-key.sh             # deploy/secrets/master.key; back it up separately
sudo chown 10001:10001 deploy/secrets/master.key
docker compose -f deploy/docker-compose.yml up -d --build
docker compose -f deploy/docker-compose.yml ps    # all services should be healthy
```

- API: through the UI only, http://127.0.0.1:8080/api/health and /api/ready (direct connections get 403)
- UI: http://127.0.0.1:8080

Ports bind to localhost only. HTTPS via a reverse proxy comes in WP-26.
If a required variable is missing, compose (or the api/worker process) stops
with a message naming it.
