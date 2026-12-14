#!/usr/bin/env bash
# Restrict CI compiler, QEMU build and runtime packages to signed Ubuntu repositories.
set -euo pipefail
case "${1:-}" in
  build) packages=(make ninja-build pkg-config libglib2.0-dev libpixman-1-dev libfdt-dev python3-venv openssl) ;;
  runtime) packages=(libglib2.0-0t64 libpixman-1-0 libfdt1 openssl) ;;
  compiler) packages=(clang) ;;
  build-network) packages=(clang make ninja-build pkg-config libglib2.0-dev libpixman-1-dev libfdt-dev libslirp-dev python3-venv) ;;
  *) exit 2 ;;
esac
missing=()
for package in "${packages[@]}"; do
  if [[ "$(dpkg-query -W -f='${db:Status-Status}' "$package" 2>/dev/null)" != installed ]]; then
    missing+=("$package")
  fi
done
if [[ ${#missing[@]} == 0 ]]; then
  exit 0
fi
owner_apt_sources="$RUNNER_TEMP/native-owner-ubuntu.sources"
owner_apt_lists="$RUNNER_TEMP/native-owner-apt-lists"
test -s /usr/share/keyrings/ubuntu-archive-keyring.gpg
mkdir -p "$owner_apt_lists/partial"
cat > "$owner_apt_sources" <<'SOURCES'
Types: deb
URIs: https://archive.ubuntu.com/ubuntu
Suites: noble noble-updates noble-backports
Components: main universe
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg

Types: deb
URIs: https://security.ubuntu.com/ubuntu
Suites: noble-security
Components: main universe
Architectures: amd64
Signed-By: /usr/share/keyrings/ubuntu-archive-keyring.gpg
SOURCES
owner_apt_options=(-o "Dir::Etc::sourcelist=$owner_apt_sources" \
                   -o 'Dir::Etc::sourceparts=-' -o "Dir::State::lists=$owner_apt_lists" \
                   -o 'Acquire::AllowInsecureRepositories=false')
sudo apt-get "${owner_apt_options[@]}" update -qq
sudo apt-get "${owner_apt_options[@]}" install -y --no-install-recommends "${missing[@]}"
