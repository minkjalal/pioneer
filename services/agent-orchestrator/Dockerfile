FROM node:24-alpine

WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev

COPY services/agent-orchestrator ./services/agent-orchestrator
COPY services/edge-gate ./services/edge-gate

RUN addgroup -S pioneer && adduser -S pioneer -G pioneer
USER pioneer
EXPOSE 3200
CMD ["node", "services/agent-orchestrator/server.js"]
