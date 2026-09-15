#!/usr/bin/env bash
# ─────────────────────────────────────────────────────────────────────────────
# BankShield — Stage 1 Development Environment Setup (WSL2 / Ubuntu 22.04)
#
# Installs and starts everything needed for Stage 1 (APK Intake & Validation):
#   - libmagic (file-type detection used by the APK validator)
#   - MongoDB 7.0 (primary datastore — Motor + PyMongo)
#   - Redis (Celery broker + result backend)
#   - Python venv + backend dependencies
#
# Usage:
#   bash scripts/setup_dev.sh
# ─────────────────────────────────────────────────────────────────────────────

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VENV_DIR="${VENV_DIR:-$HOME/.venvs/bankshield}"

info()  { echo -e "\033[1;34m[BankShield]\033[0m $*"; }
ok()    { echo -e "\033[1;32m[OK]\033[0m $*"; }
warn()  { echo -e "\033[1;33m[WARN]\033[0m $*"; }
fail()  { echo -e "\033[1;31m[FAIL]\033[0m $*" >&2; exit 1; }

if ! grep -qi microsoft /proc/version; then
  warn "Not running inside WSL2. This script targets WSL2/Ubuntu but will try to continue."
fi

cd "$REPO_ROOT"

# ── 1. System packages ────────────────────────────────────────────────────────
info "Updating apt and installing system packages..."
sudo apt-get update -y
sudo apt-get install -y \
  ca-certificates curl wget gnupg \
  libmagic1 \
  redis-server \
  python3-venv python3-pip \
  unzip

# ── 1b. Java 11 (required by Apktool and JADX) ─────────────────────────────
if ! command -v java >/dev/null 2>&1; then
  info "Installing OpenJDK 11..."
  sudo apt-get install -y openjdk-11-jdk
else
  info "Java already installed ($(java -version 2>&1 | head -1))."
fi

# ── 1c. Apktool (APK decompilation) ────────────────────────────────────────
# NOTE: raw.githubusercontent.com / github release assets are often reset by
# local ISPs; we use public GitHub proxy mirrors with a fallback, and resume
# the bitbucket-hosted jar if interrupted.
GH_PROXIES=(gh-proxy.com ghfast.top)

dl_with_mirror() {
  # dl_with_mirror <dest> <raw-url>
  local dest="$1" raw_url="$2" p size
  for p in "${GH_PROXIES[@]}"; do
    info "    trying https://$p/$raw_url"
    if curl -fsSL --retry 2 --max-time 300 -o "$dest" "https://$p/$raw_url"; then
      size="$(stat -c%s "$dest")"
      [ "$size" -gt 1000000 ] && { ok "downloaded via $p ($size bytes)"; return 0; }
    fi
  done
  return 1
}

install_apktool() {
  info "Installing Apktool 2.9.3..."
  if [ ! -f /usr/local/bin/apktool.jar ]; then
    # bitbucket is slow but reachable — resume if previously interrupted.
    if ! curl -fsSL -C - --retry 3 --max-time 600 -o /tmp/apktool.jar \
        "https://bitbucket.org/iBotPeaches/apktool/downloads/apktool_2.9.3.jar"; then
      fail "Could not download apktool jar (network blocked). Download manually to /usr/local/bin/apktool.jar"
    fi
    [ -s /tmp/apktool.jar ] || fail "apktool jar is empty"
    sudo mv /tmp/apktool.jar /usr/local/bin/apktool.jar
  fi

  # Wrapper script (official, or a standard minimal equivalent if mirrors fail).
  if [ ! -s /usr/local/bin/apktool ]; then
    if ! dl_with_mirror /tmp/apktool-wrapper \
        "https://raw.githubusercontent.com/iBotPeaches/Apktool/master/scripts/linux/apktool"; then
      info "    writing standard apktool wrapper fallback"
      cat > /tmp/apktool-wrapper <<'WRAPPER'
#!/usr/bin/env bash
SCRIPT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/apktool.jar"
JAVA_OPTS="${JAVA_OPTS:-}"
exec java $JAVA_OPTS -jar "$SCRIPT_PATH" "$@"
WRAPPER
    fi
    sudo cp /tmp/apktool-wrapper /usr/local/bin/apktool
    rm -f /tmp/apktool-wrapper
  fi
  sudo chmod +x /usr/local/bin/apktool
}
if ! command -v apktool >/dev/null 2>&1 || [ ! -f /usr/local/bin/apktool.jar ]; then
  install_apktool
else
  info "Apktool already installed."
fi

# ── 1d. JADX (Dalvik -> Java decompiler) ───────────────────────────────────
install_jadx() {
  info "Installing JADX 1.4.7..."
  local tmp_zip
  tmp_zip="$(mktemp --suffix=.zip)"
  dl_with_mirror "$tmp_zip" "https://github.com/skylot/jadx/releases/download/v1.4.7/jadx-1.4.7.zip" \
    || fail "Could not download JADX (network blocked). Download manually to /tmp and unzip to /opt/jadx"
  sudo rm -rf /opt/jadx
  sudo mkdir -p /opt/jadx
  sudo unzip -q "$tmp_zip" -d /opt/jadx
  rm -f "$tmp_zip"
  sudo ln -sf /opt/jadx/bin/jadx /usr/local/bin/jadx
}
if ! command -v jadx >/dev/null 2>&1; then
  install_jadx
else
  info "JADX already installed."
fi

# ── 2. MongoDB 7.0 (official repo for Ubuntu jammy) ─────────────────────────
if ! command -v mongod >/dev/null 2>&1; then
  info "Installing MongoDB 7.0 from the official repository..."
  curl -fsSL https://www.mongodb.org/static/pgp/server-7.0.asc \
    | sudo gpg --dearmor -o /usr/share/keyrings/mongodb-server-7.0.gpg
  echo "deb [ signed-by=/usr/share/keyrings/mongodb-server-7.0.gpg ] https://repo.mongodb.org/apt/ubuntu jammy/mongodb-org/7.0 multiverse" \
    | sudo tee /etc/apt/sources.list.d/mongodb-org-7.0.list >/dev/null
  sudo apt-get update -y
  sudo apt-get install -y mongodb-org
else
  info "MongoDB already installed ($(mongod --version | head -1))."
fi

# ── 3. Start services (systemd-aware; falls back to daemonize on WSL) ────────
start_service() {
  local name="$1"
  if systemctl --quiet is-active "$name" 2>/dev/null; then
    ok "$name already running."
  elif sudo systemctl start "$name" 2>/dev/null; then
    ok "$name started via systemd."
  else
    warn "systemd unavailable; falling back to direct daemon start for $name."
    case "$name" in
      mongod)
        sudo mkdir -p /var/lib/mongodb /var/log/mongodb
        sudo chown -R mongodb:mongodb /var/lib/mongodb /var/log/mongodb
        sudo mongod --config /etc/mongod.conf --fork >/dev/null 2>&1 \
          || warn "mongod may already be running."
        ;;
      redis-server)
        sudo redis-server --daemonize yes >/dev/null 2>&1 \
          || warn "redis-server may already be running."
        ;;
    esac
    ok "$name started directly."
  fi
}

start_service mongod
start_service redis-server

# ── 4. Python virtual environment (kept on the WSL filesystem for speed) ────
if [ ! -x "$VENV_DIR/bin/python" ]; then
  info "Creating virtual environment at $VENV_DIR"
  python3 -m venv "$VENV_DIR"
else
  info "Virtual environment already present at $VENV_DIR"
fi

info "Installing backend dependencies..."
"$VENV_DIR/bin/pip" install --upgrade pip
"$VENV_DIR/bin/pip" install -r backend/requirements.txt

# ── 5. Environment file ───────────────────────────────────────────────────────
if [ ! -f .env ]; then
  cp .env.example .env
  ok "Created .env from .env.example (edit secrets as needed)."
else
  info ".env already present."
fi

# ── 6. Sanity checks ──────────────────────────────────────────────────────────
info "Running sanity checks..."
mongod --version | head -1
redis-server --version | head -1
java -version 2>&1 | head -1
apktool --version 2>&1 | head -1
jadx --version 2>&1 | head -1
"$VENV_DIR/bin/python" -c "import magic, motor, pymongo, fastapi, celery, androguard; print('Python deps OK')"

ok "──────────────────────────────────────────────────────────────"
ok "Setup complete. Next steps:"
ok "  source $VENV_DIR/bin/activate"
ok "  make api        # FastAPI server on http://localhost:8000"
ok "  make worker     # Celery worker (analysis queue)"
ok "──────────────────────────────────────────────────────────────"
