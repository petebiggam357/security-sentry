#!/usr/bin/env bash
# Copy AppImage, deb, NSIS exe, and dmg bundles out of downloaded Actions
# artifacts, write SHA256SUMS.txt, and render release notes.
# Usage: collect-release-assets.sh <artifacts-dir> <release-dir> <notes-path>
set -euo pipefail

artifacts_dir="${1:?artifacts directory}"
release_dir="${2:?release directory}"
notes_path="${3:?release notes path}"
tag="${GITHUB_REF_NAME:?GITHUB_REF_NAME is required}"
sha="${GITHUB_SHA:?GITHUB_SHA is required}"

mkdir -p "$release_dir"
find "$release_dir" -mindepth 1 -maxdepth 1 -type f -delete

copied=0
while IFS= read -r -d '' file; do
  base="$(basename "$file")"
  # Release asset names cannot keep spaces; GitHub stores them as dots.
  # Checksums use that stored name so sha256sum -c matches the download.
  safe="${base// /.}"
  if [[ -e "$release_dir/$safe" ]]; then
    echo "Duplicate bundle name: $safe" >&2
    exit 1
  fi
  cp "$file" "$release_dir/$safe"
  copied=$((copied + 1))
done < <(find "$artifacts_dir" -type f \( -name '*.AppImage' -o -name '*.deb' -o -name '*.exe' -o -name '*.dmg' \) -print0 | sort -z)

if [[ "$copied" -eq 0 ]]; then
  echo "No AppImage, deb, exe, or dmg bundles found under $artifacts_dir" >&2
  exit 1
fi

shopt -s nullglob
appimages=("$release_dir"/*.AppImage)
debs=("$release_dir"/*.deb)
exes=("$release_dir"/*.exe)
dmgs=("$release_dir"/*.dmg)
shopt -u nullglob

[[ "${#appimages[@]}" -ge 1 ]] || { echo "Missing AppImage" >&2; exit 1; }
[[ "${#debs[@]}" -ge 1 ]] || { echo "Missing deb" >&2; exit 1; }
[[ "${#exes[@]}" -ge 1 ]] || { echo "Missing exe" >&2; exit 1; }
[[ "${#dmgs[@]}" -ge 1 ]] || { echo "Missing dmg" >&2; exit 1; }

(
  cd "$release_dir"
  # Checksum the bundles only. SHA256SUMS.txt is written by this command.
  sha256sum -b -- *.AppImage *.deb *.exe *.dmg | tee SHA256SUMS.txt
)

describe() {
  local name="$1"
  case "$name" in
    *.AppImage)
      printf -- '- Linux AppImage (`%s`). Mark it executable with `chmod +x` before launching.\n' "$name"
      ;;
    *.deb)
      printf -- '- Linux deb package (`%s`).\n' "$name"
      ;;
    *.exe)
      printf -- '- Windows x64 NSIS installer (`%s`).\n' "$name"
      ;;
    *.dmg)
      case "$name" in
        *universal*)
          printf -- '- macOS universal disk image (`%s`), Apple Silicon and Intel.\n' "$name"
          ;;
        *aarch64*|*arm64*)
          printf -- '- macOS Apple Silicon disk image (`%s`). Not a universal binary; Intel Macs are not included.\n' "$name"
          ;;
        *x86_64*|*x64*)
          printf -- '- macOS Intel disk image (`%s`). Not a universal binary; Apple Silicon Macs are not included.\n' "$name"
          ;;
        *)
          printf -- '- macOS disk image (`%s`). Architecture is the one named in the filename.\n' "$name"
          ;;
      esac
      ;;
  esac
}

prerelease=false
case "$tag" in
  *-alpha*|*-beta*|*-rc*) prerelease=true ;;
esac

{
  echo "Security Sentry ${tag}"
  echo
  echo "Unsigned desktop builds. No Apple, Microsoft, or GPG signing secrets are configured, so macOS Gatekeeper and Windows SmartScreen will warn on first open."
  echo
  echo "Assets:"
  echo
  shopt -s nullglob
  ordered=("$release_dir"/*.AppImage "$release_dir"/*.deb "$release_dir"/*.exe "$release_dir"/*.dmg)
  shopt -u nullglob
  for bundle in "${ordered[@]}"; do
    describe "$(basename "$bundle")"
  done
  echo
  echo "macOS is built on \`macos-latest\` without \`--target universal-apple-darwin\`, so the dmg matches that runner (Apple Silicon / aarch64 unless the filename says otherwise)."
  echo
  echo "The installer version and in-app version are stamped from this tag at build time."
  echo
  echo "Commit: \`${sha}\`"
  echo
  echo "### SHA256"
  echo
  echo '```'
  cat "$release_dir/SHA256SUMS.txt"
  echo '```'
} > "$notes_path"

if [[ -n "${GITHUB_OUTPUT:-}" ]]; then
  echo "prerelease=${prerelease}" >> "$GITHUB_OUTPUT"
  if [[ "$prerelease" == true ]]; then
    echo "make_latest=false" >> "$GITHUB_OUTPUT"
  else
    echo "make_latest=true" >> "$GITHUB_OUTPUT"
  fi
fi

echo "Collected ${copied} bundles for ${tag} (prerelease=${prerelease})."
