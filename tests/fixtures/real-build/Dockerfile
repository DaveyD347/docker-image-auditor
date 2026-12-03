# Built by the "real-image" CI job and audited through the Docker daemon.
# Repeats the classic "delete the key in a later step" mistake.
FROM alpine:3.20
ARG API_TOKEN
ENV DB_PASSWORD=not-a-real-password
COPY id_rsa /root/.ssh/id_rsa
RUN test -n "$API_TOKEN" && rm /root/.ssh/id_rsa
EXPOSE 22
CMD ["sleep", "infinity"]
