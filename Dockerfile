FROM node:22-slim
WORKDIR /app
COPY package.json server.js ./
COPY public ./public
ENV DATA_DIR=/data
EXPOSE 3000
CMD ["node", "server.js"]
