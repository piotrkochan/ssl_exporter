FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e AS build

RUN apk --update add ca-certificates
RUN echo "ssl:*:100:ssl" > /tmp/group && \
    echo "ssl:*:100:100::/:/ssl_exporter" > /tmp/passwd

FROM scratch

COPY --from=build /etc/ssl/certs/ca-certificates.crt /etc/ssl/certs/ca-certificates.crt
COPY --from=build /tmp/group \
    /tmp/passwd \
    /etc/
COPY ssl_exporter /

USER ssl:ssl
EXPOSE 9219/tcp
ENTRYPOINT ["/ssl_exporter"]
