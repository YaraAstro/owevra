FROM docker.io/library/node:22.20.0-bookworm-slim
WORKDIR /app
ENV NODE_ENV=production OWERA_BROKER_PORT=8443 OWERA_BROKER_REGISTRATION_FILE=/run/owerva/registration.json
COPY infrastructure/docker/bundles/egress-broker ./
USER 65532:65532
ENTRYPOINT ["node", "/app/dist/main.js"]
