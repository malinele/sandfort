# Test image for tests/test_docker_git_lfs_b127.py (B127): git and git-lfs in a sandbox image.
#
# Build once on a host with Docker (the tests never build or pull it):
#   docker build -t sandfort-test-git-lfs:local tests/dockerfiles/git-lfs
# To reuse a base image that is already on the host, for example:
#   docker build --build-arg BASE=debian:bookworm-slim -t sandfort-test-git-lfs:local tests/dockerfiles/git-lfs
ARG BASE=python:3.12-slim
FROM ${BASE}
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates git git-lfs \
    && rm -rf /var/lib/apt/lists/*
