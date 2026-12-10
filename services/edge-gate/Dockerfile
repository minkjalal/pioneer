FROM node:24-alpine

WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev

COPY services/edge-gate ./services/edge-gate
COPY services/control-plane/db.js ./services/control-plane/db.js

RUN addgroup -S pioneer && adduser -S pioneer -G pioneer
USER pioneer
EXPOSE 3100
CMD ["node", "services/edge-gate/server.js"]
