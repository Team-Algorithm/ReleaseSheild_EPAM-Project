FROM node:22-bookworm-slim

WORKDIR /app

COPY packages/backend/package.json ./
RUN npm install --omit=dev

COPY packages/backend/tsconfig.json ./
COPY packages/backend/src ./src

# Install devDependencies temporarily to compile TypeScript, then prune
RUN npm install --include=dev && npm run build && npm prune --omit=dev

EXPOSE 4000

CMD ["node", "dist/index.js"]
