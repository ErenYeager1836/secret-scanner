# syntax=docker/dockerfile:1
# Container image for secret-scanner, published to ghcr.io/erenyeager1836/secret-scanner.
#
#   docker run --rm -v "$PWD:/src" ghcr.io/erenyeager1836/secret-scanner .
#
# Stage 1 builds the wheel; stage 2 installs only that wheel into a slim
# runtime that runs as an unprivileged user.

FROM python:3.12-slim AS build
WORKDIR /build
RUN pip install --no-cache-dir build
COPY pyproject.toml README.md LICENSE ./
COPY secret_scanner ./secret_scanner
RUN python -m build --wheel --outdir /dist

FROM python:3.12-slim AS runtime
LABEL org.opencontainers.image.description="Secret and credential leak scanner for directories and git history"
ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
RUN apt-get update \
    && apt-get install -y --no-install-recommends git \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /dist/*.whl /tmp/
RUN pip install --no-cache-dir /tmp/*.whl && rm -f /tmp/*.whl
# Mounted repositories are owned by the host user, not uid 10001; let git
# read them anyway so --git scans work.
RUN git config --system --add safe.directory "*"
RUN useradd --uid 10001 --create-home --shell /usr/sbin/nologin scanner
USER 10001
WORKDIR /src
ENTRYPOINT ["secret-scanner"]
CMD ["--help"]
