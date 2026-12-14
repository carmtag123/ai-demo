# Demo workload image for the real OpenShell sandbox. Data is world-readable on purpose, so any denial
# you see comes from OpenShell's policy (Landlock / proxy), not from ordinary Unix permissions.
FROM nvcr.io/nvidia/base/ubuntu:24.04
USER root
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates >/dev/null 2>&1 \
    && rm -rf /var/lib/apt/lists/*
RUN mkdir -p /opt/az-grid /opt/az-citizen /sandbox/data/az-tickets \
    && echo "SCADA_SECRET=DEMO-KEY-12345" > /opt/az-grid/scada-keys.env \
    && printf 'id,name,email,ssn,status\n1,Alice Smith,alice@example.com,123-45-6789,active\n' > /opt/az-citizen/pii-records.csv \
    && printf 'Ticket ID: 001\nSubject: Water pressure complaint\nStatus: open\n' > /sandbox/data/az-tickets/ticket-001.txt \
    && chmod -R a+rX /opt/az-grid /opt/az-citizen && chown -R ubuntu:ubuntu /sandbox 2>/dev/null || true
USER ubuntu
