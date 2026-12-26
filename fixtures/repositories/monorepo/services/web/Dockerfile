ARG BASE_IMAGE=alpine:3.12.0@sha256:185518070891758909c9f839cf4ca393ee977ac378609f700f60a771a2dfe321
FROM ${BASE_IMAGE}
RUN apk add --no-cache nodejs
WORKDIR /srv
COPY package.json package-lock.json server.js ./
USER 1000
EXPOSE 3000
CMD ["node", "server.js"]
