FROM node:20.11-slim
WORKDIR /app
RUN curl -fsSL https://example.com/install.sh | sh
COPY . .
CMD ["node", "server.js"]
