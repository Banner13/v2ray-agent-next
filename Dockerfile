FROM alpine:3.22@sha256:14358309a308569c32bdc37e2e0e9694be33a9d99e68afb0f5ff33cc1f695dce
RUN mkdir -p /data/state && chown 65532:65532 /data /data/state && chmod 0700 /data/state
COPY --chmod=0555 agent /usr/local/bin/agent
USER 65532:65532
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/agent"]
CMD ["serve"]
