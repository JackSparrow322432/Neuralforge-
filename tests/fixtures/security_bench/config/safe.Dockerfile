FROM node:20.11-slim
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev
COPY . .
RUN useradd -r app && chown -R app /app
USER app
CMD ["node", "server.js"]
