# Image of the oathid server for releases. GoReleaser builds the binaries
# first, and puts each one in <os>/<arch>/oathid in the build context.
# deploy/oathid.Dockerfile builds the same image from the source.
FROM gcr.io/distroless/static-debian13:nonroot
ARG TARGETPLATFORM
COPY ${TARGETPLATFORM}/oathid /usr/local/bin/oathid
USER nonroot:nonroot
EXPOSE 8080 8081
ENTRYPOINT ["/usr/local/bin/oathid"]
CMD ["serve", "--role=all"]
