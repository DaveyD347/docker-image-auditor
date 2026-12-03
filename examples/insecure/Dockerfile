# A deliberately insecure Dockerfile for demonstrating dockaudit.
# Every problem here is one that shows up in real-world images.
FROM node

ARG NPM_TOKEN
ENV DATABASE_URL=postgres://app:s3cr3t-passw0rd@db.internal:5432/app \
    AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE \
    NODE_TLS_REJECT_UNAUTHORIZED=0

RUN apt-get update && apt-get install -y openssh-server sudo \
 && curl -fsSL https://deb.nodesource.com/setup_22.x | bash -

WORKDIR /app
COPY . .
COPY id_rsa /root/.ssh/id_rsa
RUN echo "//registry.npmjs.org/:_authToken=${NPM_TOKEN}" > .npmrc \
 && npm ci \
 && rm /root/.ssh/id_rsa

ADD https://example.com/tools/healthcheck.sh /usr/local/bin/
ADD config.json /app/config.json
RUN chmod -R 777 /app

EXPOSE 22 3000
CMD ["node", "server.js"]
