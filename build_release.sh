docker buildx build \
  --build-arg BUILDKIT_INLINE_CACHE=1 \
  --platform linux/arm64,linux/amd64 \
  --label org.opencontainers.image.source=https://github.com/monitoring-projects/krr-x \
  --tag ghcr.io/monitoring-projects/krr-x:${TAG} \
  --push \
  .