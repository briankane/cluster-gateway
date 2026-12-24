# Build from credential-providers/: docker build -f spire/Dockerfile .
FROM --platform=$BUILDPLATFORM golang:1.27.3-alpine@sha256:fa3d596898d9f126af7c01d14ee7597bab3f39cccf392ef36b69fe77cd681f18 AS builder
ARG TARGETOS
ARG TARGETARCH

WORKDIR /workspace
COPY go.mod go.sum ./
COPY spire/go.mod spire/go.sum spire/
RUN cd spire && go mod download
COPY . .
RUN cd spire && CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /spire-provider ./cmd/spire-provider

FROM gcr.io/distroless/static:nonroot
COPY --from=builder /spire-provider /spire-provider
USER 65532:65532
ENTRYPOINT ["/spire-provider"]
