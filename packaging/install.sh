#!/bin/sh
# Installs ProveFire @VERSION@ on Linux, or on a Mac with an Apple chip:
#   curl -fsSL https://github.com/Mrutyunjaya98Gouda/provefire/releases/download/v@VERSION@/install.sh | sh
# It compares the download with the list of checksums of the same release. To
# check in addition who built the files, see "Install" in the README.
set -eu

# All of it is one function, so that half a download does nothing.
main() {
  version=@VERSION@
  from=${PROVEFIRE_FROM:-https://github.com/Mrutyunjaya98Gouda/provefire/releases/download/v$version}
  case $(uname -s)-$(uname -m) in
    Linux-x86_64) target=linux-amd64 ;;
    Linux-aarch64 | Linux-arm64) target=linux-arm64 ;;
    Darwin-arm64) target=darwin-arm64 ;;
    *) fail "there is no file for $(uname -s) on $(uname -m)" ;;
  esac
  kind=
  case $target in
    linux-*)
      if have apt-get && have dpkg; then kind=.deb
      elif have rpm && { have dnf || have yum || have zypper; }; then kind=.rpm; fi ;;
    *) ;;
  esac
  file=provefire-$version-$target$kind

  sudo=
  if [ "$(id -u)" != 0 ]; then
    have sudo || fail "run this as root, or install sudo"
    sudo=sudo
  fi
  # Root installs the file, so nobody else may change it after the check. The
  # folder of mktemp belongs to this user alone.
  dir=$(mktemp -d)
  trap 'rm -rf "$dir"' EXIT
  echo "Downloading $file"
  get "$from/$file" "$dir/$file"
  get "$from/SHA256SUMS" "$dir/SHA256SUMS"
  want=$(awk -v f="$file" '$2 == f || $2 == "*" f {print $1}' "$dir/SHA256SUMS")
  if have sha256sum; then is=$(sha256sum "$dir/$file"); else is=$(shasum -a 256 "$dir/$file"); fi
  is=${is%% *}
  if [ -z "$want" ] || [ "$want" != "$is" ]; then fail "the checksum of $file is wrong. Nothing was installed"; fi

  [ -z "$sudo" ] || echo "Installing it. This needs your password if sudo asks for it"
  case $kind in
    .deb)
      $sudo dpkg -i "$dir/$file" ;;
    .rpm)
      $sudo rpm -U --replacepkgs --oldpackage "$dir/$file" ;;
    *)
      $sudo mkdir -p /usr/local/bin
      $sudo install -m 755 "$dir/$file" /usr/local/bin/provefire ;;
  esac
  got=$(provefire version) || fail "it is installed, but does not start"
  if [ "$got" != "$version" ]; then
    fail "another version ($got) is found first, in $(command -v provefire). Remove it"
  fi
  echo "ProveFire $version is installed. Start it with: provefire ui"
}

have() { command -v "$1" >/dev/null 2>&1; }
fail() { echo "ProveFire: $1" >&2; exit 1; }
get() {
  if have curl; then curl -fsSL --retry 3 -o "$2" "$1"
  elif have wget; then wget -qO "$2" "$1"
  else fail "curl or wget is needed"; fi || fail "$1 cannot be loaded"
}

main
