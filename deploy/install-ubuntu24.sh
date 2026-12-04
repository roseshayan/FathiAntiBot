#!/usr/bin/env bash
set -euo pipefail

# Easy installer for Ubuntu 24.04 LTS
# Usage:
#   sudo bash deploy/install-ubuntu24.sh --docker
#   sudo bash deploy/install-ubuntu24.sh --systemd

MODE="${1:---docker}"
INSTALL_DIR="/opt/fathibot-anti"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"

if [[ "${EUID}" -ne 0 ]]; then
  echo "Please run as root (e.g., sudo bash deploy/install-ubuntu24.sh ${MODE})"
  exit 1
fi

echo "==> Installing FathiBotAnti on Ubuntu 24.04 (mode: ${MODE})..."

if [[ "${MODE}" == "--docker" ]]; then
  if ! command -v docker >/dev/null 2>&1; then
    echo "==> Installing Docker Engine & Compose plugin..."
    apt-get update -y
    apt-get install -y ca-certificates curl gnupg
    install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg | gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    chmod a+r /etc/apt/keyrings/docker.gpg
    echo \
      "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
      $(. /etc/os-release && echo "${VERSION_CODENAME}") stable" | tee /etc/apt/sources.list.d/docker.list >/dev/null
    apt-get update -y
    apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
  fi

  mkdir -p "${INSTALL_DIR}"
  cp -a "${REPO_ROOT}/." "${INSTALL_DIR}/"
  cd "${INSTALL_DIR}"

  if [[ ! -f .env ]]; then
    cp .env.example .env
    echo "Created ${INSTALL_DIR}/.env from .env.example."
    echo "Edit ${INSTALL_DIR}/.env with your BOT_TOKEN and TARGET_USER_IDS, then run:"
    echo "  cd ${INSTALL_DIR} && docker compose up -d --build"
    exit 0
  fi

  mkdir -p data/reference_photos logs/scammer_photos
  chown -R 1000:1000 data logs
  docker compose up -d --build
  echo "==> FathiBotAnti is running in Docker! View logs with: docker compose logs -f"

elif [[ "${MODE}" == "--systemd" ]]; then
  apt-get update -y
  apt-get install -y python3 python3-venv python3-pip

  if ! id -u fathibot >/dev/null 2>&1; then
    useradd --system --home-dir "${INSTALL_DIR}" --shell /usr/sbin/nologin fathibot
  fi

  mkdir -p "${INSTALL_DIR}"
  cp -a "${REPO_ROOT}/." "${INSTALL_DIR}/"
  cd "${INSTALL_DIR}"

  python3 -m venv .venv
  .venv/bin/pip install --upgrade pip
  .venv/bin/pip install -r requirements.txt
  .venv/bin/pip install --no-deps .

  mkdir -p data/reference_photos logs/scammer_photos
  if [[ ! -f .env ]]; then
    cp .env.example .env
  fi

  chown -R fathibot:fathibot "${INSTALL_DIR}"
  cp deploy/fathibot.service /etc/systemd/system/fathibot.service
  systemctl daemon-reload
  systemctl enable fathibot

  if grep -q "REPLACE_WITH_YOUR_BOT_TOKEN" .env; then
    echo "Created ${INSTALL_DIR}/.env."
    echo "Edit ${INSTALL_DIR}/.env first, then start the service:"
    echo "  sudo systemctl start fathibot"
  else
    systemctl restart fathibot
    echo "==> FathiBotAnti systemd service started! Check status with: systemctl status fathibot"
  fi
else
  echo "Unknown option: ${MODE}"
  echo "Usage: sudo bash deploy/install-ubuntu24.sh [--docker|--systemd]"
  exit 1
fi
