FROM node:24-alpine

RUN apk add --no-cache docker-cli
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev

COPY services ./services
COPY public ./public

RUN mkdir -p /data && chown -R node:node /app /data
EXPOSE 3000
CMD ["node", "services/control-plane/server.js"]
