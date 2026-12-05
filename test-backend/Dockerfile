# COINBREAKER test backend — deliberately vulnerable fixture, Railway service.
# Deployed ONLY as the owner's own isolated test target (owner-approved 2026-12-05)
# so the COINBREAKER app can run its coin tests from a phone. Fake users only,
# no real data, no real money. Local runs still bind 127.0.0.1:5050 (see app.py).
FROM python:3.12-slim
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt
COPY app.py .
ENV PORT=5050
EXPOSE 5050
CMD ["sh", "-c", "gunicorn -b 0.0.0.0:${PORT:-5050} app:app"]
