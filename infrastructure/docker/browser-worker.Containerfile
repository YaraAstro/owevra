# Pinned Playwright runtime matching packages/browser/package.json (1.65.1)
FROM mcr.microsoft.com/playwright:v1.65.1-noble
ENV NODE_ENV=production OWERA_WORKER_TYPE=browser OWERA_CHROMIUM_SANDBOX=1 HOME=/tmp XDG_CONFIG_HOME=/tmp/.config XDG_CACHE_HOME=/tmp/.cache
WORKDIR /app
COPY infrastructure/docker/bundles/browser-worker ./
USER pwuser
ENTRYPOINT ["node", "/app/dist/main.js"]
