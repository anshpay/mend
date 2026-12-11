#!/usr/bin/env bash
set -euo pipefail

# Hermetic local CI mirroring .github/workflows/ci.yml inside a clean Ubuntu 24.04
# container (Podman or Docker). Tests the exact committed Git ref (default: HEAD)
# with stable Rust (fmt, clippy, tests for default and --no-default-features) and
# MSRV (1.89.0) compilation checks.
#
# Usage:
#   scripts/ci.sh                  # Verify HEAD in clean Ubuntu 24.04 container
#   scripts/ci.sh --ref <git-ref>  # Verify a specific commit/branch/tag
#   scripts/ci.sh --rebuild-image  # Force rebuild of the cached CI container image
#   scripts/ci.sh --native         # Run directly on host instead of container

ROOT_DIR="$(git rev-parse --show-toplevel)"
cd "${ROOT_DIR}"

REF="HEAD"
MODE="container"
REBUILD_IMAGE=0
MSRV="1.89.0"
IMAGE_NAME="mend-ci:ubuntu-24.04-msrv-${MSRV}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --ref)
            [[ $# -ge 2 ]] || { echo "error: --ref requires an argument" >&2; exit 2; }
            REF="$2"
            shift 2
            ;;
        --rebuild-image)
            REBUILD_IMAGE=1
            shift
            ;;
        --native)
            MODE="native"
            shift
            ;;
        -h|--help)
            sed -n '4,14p' "$0" | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            exit 2
            ;;
    esac
done

COMMIT_SHA="$(git rev-parse --verify "${REF}^{commit}")"
SHORT_SHA="$(git rev-parse --short "${COMMIT_SHA}")"

echo "==> Verifying commit ${SHORT_SHA} (${REF})"

run_ci_commands() {
    local cargo_msrv="$1"
    export CARGO_TERM_COLOR=always

    echo "==> [1/7] cargo fmt --all -- --check"
    cargo fmt --all -- --check

    echo "==> [2/7] cargo clippy (default features)"
    cargo clippy --locked --all-targets -- -D warnings

    echo "==> [3/7] cargo clippy (--no-default-features)"
    cargo clippy --locked --no-default-features --all-targets -- -D warnings

    echo "==> [4/7] cargo test (default features)"
    cargo test --locked

    echo "==> [5/7] cargo test (--no-default-features)"
    cargo test --locked --no-default-features

    echo "==> [6/7] cargo +${cargo_msrv} check (default features)"
    cargo "+${cargo_msrv}" check --locked --all-targets

    echo "==> [7/7] cargo +${cargo_msrv} check (--no-default-features)"
    cargo "+${cargo_msrv}" check --locked --no-default-features --all-targets
}

if [[ "${MODE}" == "native" ]]; then
    if ! rustup toolchain list | grep -q "^${MSRV}"; then
        echo "==> Installing MSRV toolchain ${MSRV} via rustup"
        rustup toolchain install "${MSRV}" --profile minimal
    fi
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "${TMP_DIR}"' EXIT
    git archive --format=tar "${COMMIT_SHA}" | tar -x -C "${TMP_DIR}"
    (
        cd "${TMP_DIR}"
        export CARGO_TARGET_DIR="${ROOT_DIR}/target/ci-native"
        run_ci_commands "${MSRV}"
    )
    echo "==> Local native CI passed for ${SHORT_SHA}"
    exit 0
fi

# Select working container runtime (prefer rootless podman, fall back to docker).
RUNTIME=""
if command -v podman >/dev/null 2>&1 && podman info >/dev/null 2>&1; then
    RUNTIME="podman"
elif command -v docker >/dev/null 2>&1 && docker info >/dev/null 2>&1; then
    RUNTIME="docker"
else
    echo "error: neither podman nor docker is accessible (use --native to run on host)" >&2
    exit 1
fi

echo "==> Using container runtime: ${RUNTIME}"

if [[ "${REBUILD_IMAGE}" -eq 1 ]] || ! "${RUNTIME}" image inspect "${IMAGE_NAME}" >/dev/null 2>&1; then
    echo "==> Building cached CI image ${IMAGE_NAME} (one-time setup)"
    BUILD_CTX="$(mktemp -d)"
    trap 'rm -rf "${BUILD_CTX}"' EXIT
    cat >"${BUILD_CTX}/Containerfile" <<'CONTAINERFILE'
FROM docker.io/library/ubuntu:24.04

ARG DEBIAN_FRONTEND=noninteractive
ARG MSRV=1.89.0

RUN apt-get update && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        curl \
        diffutils \
        git \
        libsystemd-dev \
        pkg-config \
    && rm -rf /var/lib/apt/lists/*

RUN useradd --create-home --shell /bin/bash ci

USER ci
WORKDIR /home/ci
ENV HOME=/home/ci
ENV CARGO_HOME=/home/ci/.cargo
ENV RUSTUP_HOME=/home/ci/.rustup
ENV PATH="/home/ci/.cargo/bin:${PATH}"

RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
        | sh -s -- -y --profile minimal --default-toolchain stable --component rustfmt,clippy \
    && rustup toolchain install "${MSRV}" --profile minimal

RUN mkdir -p /home/ci/.cargo/registry /home/ci/.cargo/git /home/ci/target
CONTAINERFILE
    "${RUNTIME}" build \
        --tag "${IMAGE_NAME}" \
        --build-arg "MSRV=${MSRV}" \
        -f "${BUILD_CTX}/Containerfile" \
        "${BUILD_CTX}"
    rm -rf "${BUILD_CTX}"
    trap - EXIT
fi

# Ensure cache volumes exist and are writable by the non-root container user.
for vol in mend-ci-cargo-registry mend-ci-cargo-git mend-ci-target; do
    "${RUNTIME}" volume inspect "${vol}" >/dev/null 2>&1 || "${RUNTIME}" volume create "${vol}" >/dev/null
done

# Stream the exact committed tree into a fresh temporary directory inside the container.
git archive --format=tar "${COMMIT_SHA}" | "${RUNTIME}" run --rm -i \
    --env "CARGO_TERM_COLOR=always" \
    --env "CARGO_TARGET_DIR=/home/ci/target" \
    --env "MSRV=${MSRV}" \
    --mount "type=volume,source=mend-ci-cargo-registry,target=/home/ci/.cargo/registry" \
    --mount "type=volume,source=mend-ci-cargo-git,target=/home/ci/.cargo/git" \
    --mount "type=volume,source=mend-ci-target,target=/home/ci/target" \
    "${IMAGE_NAME}" \
    bash -euo pipefail -c '
        mkdir -p /tmp/src
        tar -x -C /tmp/src
        cd /tmp/src

        echo "==> Toolchain versions"
        rustc --version
        rustc "+${MSRV}" --version

        echo "==> [1/7] cargo fmt --all -- --check"
        cargo fmt --all -- --check

        echo "==> [2/7] cargo clippy (default features)"
        cargo clippy --locked --all-targets -- -D warnings

        echo "==> [3/7] cargo clippy (--no-default-features)"
        cargo clippy --locked --no-default-features --all-targets -- -D warnings

        echo "==> [4/7] cargo test (default features)"
        cargo test --locked

        echo "==> [5/7] cargo test (--no-default-features)"
        cargo test --locked --no-default-features

        echo "==> [6/7] cargo +${MSRV} check (default features)"
        cargo "+${MSRV}" check --locked --all-targets

        echo "==> [7/7] cargo +${MSRV} check (--no-default-features)"
        cargo "+${MSRV}" check --locked --no-default-features --all-targets
    '

echo "==> Hermetic Ubuntu 24.04 CI passed for ${SHORT_SHA}"
