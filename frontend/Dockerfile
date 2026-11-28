# syntax=docker/dockerfile:1
FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build
EXPOSE 5173
# `vite preview` serves dist/ and proxies /api using vite.config.js (API_TARGET)
CMD ["npm", "run", "preview"]