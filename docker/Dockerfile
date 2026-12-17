# syntax=docker/dockerfile:1.28.0@sha256:bb22d9815c728170f72750f4e5b0d672e06176142e1d602c7e66c050100b7e5b
# The infra container image (plan Z1.1.6a), linux/amd64 and linux/arm64:
# - infra from this repository, its dependencies hash-pinned from uv.lock;
# - the tools pinned in src/infra/adapters/tools/tools.lock.yaml, installed by
#   infra.adapters.tools._fetch, which checks the archive and the binary sha256;
# - Checkov from src/infra/adapters/tools/checkov.requirements.txt (hash-pinned);
# - tini as init: signals go to infra's process group, zombies are reaped.
# Build: docker build -f docker/Dockerfile -t infra-agent .

ARG PYTHON_IMAGE=python:3.14.11-slim-trixie@sha256:03d49e06b761277805c529646a538515c22d7b1e2240fc62b704b0e027a2ae2e
ARG UV_IMAGE=ghcr.io/astral-sh/uv:0.13.7@sha256:96f40d3904aad8d0bd010539001d36c8e2188b981e1334471a90c4a1d93bb490

FROM ${UV_IMAGE} AS uv

# The infra wheel and a venv with its hash-pinned runtime dependencies.
FROM ${PYTHON_IMAGE} AS build
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_NO_CACHE=1 \
    UV_PYTHON_DOWNLOADS=never
WORKDIR /src
COPY pyproject.toml uv.lock README.md ./
COPY src ./src
# No UV_PYTHON: it would make uv pip install into the system Python, not the venv.
RUN uv build --wheel --out-dir /dist \
 && uv export --locked --no-default-groups --no-emit-project --format requirements.txt \
      --output-file /dist/requirements.txt \
 && uv venv /opt/infra --python /usr/local/bin/python3.14 \
 && VIRTUAL_ENV=/opt/infra uv pip install --require-hashes --only-binary :all: --no-deps \
      -r /dist/requirements.txt \
 && VIRTUAL_ENV=/opt/infra uv pip install --no-deps /dist/*.whl

# The pinned tools: both checksums from tools.lock.yaml, nothing downloaded is run.
FROM build AS tools
ARG TARGETARCH
RUN /opt/infra/bin/python -m infra.adapters.tools._fetch \
      --arch "${TARGETARCH}" --bin /out/bin --plugins /out/plugins

# tini 0.19.0: sha256 from the release's .sha256sum files, checked with its GPG signature by
# python -m infra.adapters.tools._lockgen (Z1.1.6c); the generator never overwrites these sums.
FROM scratch AS tini-amd64
ADD --checksum=sha256:c5b0666b4cb676901f90dfcb37106783c5fe2077b04590973b885950611b30ee --chmod=0755 \
    https://github.com/krallin/tini/releases/download/v0.19.0/tini-static-amd64 /tini
FROM scratch AS tini-arm64
ADD --checksum=sha256:eae1d3aa50c48fb23b8cbdf4e369d0910dfc538566bfd09df89a774aa84a48b9 --chmod=0755 \
    https://github.com/krallin/tini/releases/download/v0.19.0/tini-static-arm64 /tini
FROM tini-${TARGETARCH} AS tini

# Checkov in its own venv: its dependencies clash with infra's.
FROM ${PYTHON_IMAGE} AS checkov
COPY --from=uv /uv /usr/local/bin/uv
ENV UV_COMPILE_BYTECODE=1 \
    UV_NO_CACHE=1 \
    UV_PYTHON_DOWNLOADS=never
COPY src/infra/adapters/tools/checkov.requirements.txt /tmp/checkov.requirements.txt
RUN uv venv /opt/checkov --python /usr/local/bin/python3.14 \
 && VIRTUAL_ENV=/opt/checkov uv pip install --require-hashes --only-binary :all: --no-deps \
      -r /tmp/checkov.requirements.txt

FROM ${PYTHON_IMAGE} AS image
ARG REVISION=unknown
# The project version from pyproject.toml (tests/test_docker.py keeps them equal).
ARG VERSION=0.1.0.dev0
LABEL org.opencontainers.image.title="infra" \
      org.opencontainers.image.source="https://github.com/berthkit/infra-agent" \
      org.opencontainers.image.revision="${REVISION}" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=tini /tini /usr/local/bin/tini
COPY --from=tools /out/bin/ /usr/local/bin/
COPY --from=tools /out/plugins/ /opt/tflint/plugins/
COPY --from=checkov /opt/checkov /opt/checkov
COPY --from=build /opt/infra /opt/infra
RUN ln -s /opt/checkov/bin/checkov /usr/local/bin/checkov \
 && ln -s /opt/infra/bin/infra /usr/local/bin/infra \
 && useradd --uid 10001 --create-home --shell /usr/sbin/nologin infra \
 && mkdir /work \
 && chown 10001:10001 /work
ENV TFLINT_PLUGIN_DIR=/opt/tflint/plugins \
    TINI_SUBREAPER=1
USER 10001
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/tini", "-g", "--", "infra"]
CMD ["doctor"]

# The test suite inside the image (CI job image): pytest from uv.lock's dev group.
FROM image AS test
USER root
COPY --from=uv /uv /tmp/uv
COPY pyproject.toml uv.lock /tmp/lock/
RUN cd /tmp/lock \
 && UV_NO_CACHE=1 /tmp/uv export --locked --only-group dev --no-emit-project \
      --format requirements.txt --output-file /tmp/dev.txt \
 && UV_NO_CACHE=1 VIRTUAL_ENV=/opt/infra /tmp/uv pip install --require-hashes --only-binary :all: \
      --no-deps -r /tmp/dev.txt \
 && rm -rf /tmp/uv /tmp/lock /tmp/dev.txt
COPY --chown=10001:10001 pyproject.toml /work/pyproject.toml
COPY --chown=10001:10001 .dockerignore /work/.dockerignore
COPY --chown=10001:10001 tests /work/tests
COPY --chown=10001:10001 docs /work/docs
COPY --chown=10001:10001 docker /work/docker
ENV PATH=/opt/infra/bin:${PATH}
USER 10001
ENTRYPOINT ["/usr/local/bin/tini", "-g", "--"]
# tests/ci reads .github/, which is not in the build context; the test job runs it
# (plan Z1.1.8, P6a).
CMD ["pytest", "-q", "-rs", "-p", "no:cacheprovider", "--ignore=tests/ci"]

# The default target: the runtime image.
FROM image
