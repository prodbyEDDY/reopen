FROM node:24-alpine

WORKDIR /app
COPY server/package.json ./server/
COPY server/src ./server/src
COPY catalogs/strategies.json ./catalogs/strategies.json

ENV PORT=8787
ENV STRATEGIES_PATH=/app/catalogs/strategies.json
USER node
EXPOSE 8787

CMD ["node", "/app/server/src/index.mjs"]
