FROM node:24-alpine

RUN addgroup -g 10001 -S sandbox && adduser -u 10001 -S sandbox -G sandbox
WORKDIR /app
COPY services/sandbox-runner/container-worker.js ./container-worker.js

USER 10001:10001
EXPOSE 8080
CMD ["node", "/app/container-worker.js", "--mode=static"]
