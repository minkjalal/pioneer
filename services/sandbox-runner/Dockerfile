FROM node:24-alpine

RUN apk add --no-cache docker-cli
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev

COPY services/sandbox-runner ./services/sandbox-runner

EXPOSE 3300
CMD ["node", "services/sandbox-runner/server.js"]
