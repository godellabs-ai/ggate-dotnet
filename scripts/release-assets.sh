#!/usr/bin/env bash
# Build, verify, checksum, and upload .NET SDK NuGet release assets to a GitHub release.
#
# Expected assets (matching existing godellabs-ai/ggate-dotnet releases):
#   - GodelGate.<version>.nupkg
#   - GodelGate.AI.<version>.nupkg
#   - GodelGate.AutoGen.<version>.nupkg
#   - GodelGate.Microsoft365.<version>.nupkg
#   - GodelGate.SemanticKernel.<version>.nupkg
#   - SHA256SUMS
set -euo pipefail

CALLER_PWD="$(pwd)"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
DEFAULT_REPO="godellabs-ai/ggate-dotnet"

PACKAGE_IDS=(
  "GodelGate"
  "GodelGate.AI"
  "GodelGate.AutoGen"
  "GodelGate.Microsoft365"
  "GodelGate.SemanticKernel"
)

STAGE_DIR=""
TEST_GGATE_HOME=""

cleanup() {
  if [ -n "$STAGE_DIR" ] && [ -d "$STAGE_DIR" ]; then
    rm -rf "$STAGE_DIR"
  fi
  if [ -n "$TEST_GGATE_HOME" ] && [ -d "$TEST_GGATE_HOME" ]; then
    rm -rf "$TEST_GGATE_HOME"
  fi
}
trap cleanup EXIT

log() {
  printf '==> %s\n' "$*"
}

warn() {
  printf 'WARNING: %s\n' "$*" >&2
}

die() {
  printf 'ERROR: %s\n' "$*" >&2
  exit 1
}

usage() {
  cat <<'EOF'
Usage: scripts/release-assets.sh [options] <release-tag>

Build the five GodelGate NuGet packages (.nupkg), verify embedded versions
and SHA256SUMS, and upload the assets to a GitHub release.

Arguments:
  <release-tag>          Release tag or version (e.g. v0.6.0 or 0.6.0; normalized to v<version>)

Options:
  --repo OWNER/REPO      GitHub repository (default: inferred from origin, else godellabs-ai/ggate-dotnet)
  --out-dir DIR          Copy generated assets and SHA256SUMS into DIR
  --build-only           Build and verify assets locally without uploading (default --out-dir: artifacts/release-<tag>)
  --dry-run              Run tests, build, verify, and print planned GitHub upload without modifying GitHub
  --skip-tests           Skip dotnet test validation before packaging
  --create               Create the GitHub release if it does not already exist
  --draft                When used with --create, create the release as a draft
  --prerelease           When used with --create, mark the release as a prerelease
  --target REF           When used with --create, target commit/branch for the release tag
  --title TITLE          When used with --create, release title (default: <release-tag>)
  --notes TEXT           When used with --create, release body text
  --notes-file PATH      When used with --create, read release body from PATH
  --generate-notes       When used with --create, auto-generate release notes (default if no notes given)
  -h, --help             Show this help message
EOF
}

resolve_caller_path() {
  local p="$1"
  if [[ "$p" = /* ]]; then
    printf '%s\n' "$p"
  else
    printf '%s/%s\n' "$CALLER_PWD" "$p"
  fi
}

infer_repo() {
  local url
  url="$(git -C "$ROOT" remote get-url origin 2>/dev/null || true)"
  url="${url%/}"
  url="${url%.git}"
  if [[ "$url" =~ github\.com[:/]([^/]+/[^/]+)$ ]]; then
    printf '%s\n' "${BASH_REMATCH[1]}"
  else
    printf '%s\n' "$DEFAULT_REPO"
  fi
}

sha256_entries() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$@"
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$@"
  else
    die "neither shasum nor sha256sum is installed"
  fi
}

sha256_verify() {
  if command -v shasum >/dev/null 2>&1; then
    shasum -a 256 -c "$1"
  elif command -v sha256sum >/dev/null 2>&1; then
    sha256sum -c "$1"
  else
    die "neither shasum nor sha256sum is installed"
  fi
}

check_source_versions() {
  local expected_version="$1"

  if command -v python3 >/dev/null 2>&1; then
    python3 - "$ROOT" "$expected_version" "${PACKAGE_IDS[@]}" <<'PY'
import pathlib
import re
import sys
import xml.etree.ElementTree as ET

root = pathlib.Path(sys.argv[1])
expected = sys.argv[2]
package_ids = sys.argv[3:]

props_path = root / "Directory.Build.props"
props_tree = ET.parse(props_path)
props_version = None
for elem in props_tree.getroot().iter():
    if elem.tag.split("}")[-1] == "Version":
        props_version = (elem.text or "").strip()
        break

gate_client_text = (root / "src/GodelGate/GateClient.cs").read_text(encoding="utf-8")
m = re.search(r'public\s+const\s+string\s+Version\s*=\s*"([^"]+)"\s*;', gate_client_text)
client_version = m.group(1) if m else None

errors = []
if props_version != expected:
    errors.append(f"Directory.Build.props <Version> is {props_version!r}, expected {expected!r}")
if client_version != expected:
    errors.append(f"src/GodelGate/GateClient.cs Version is {client_version!r}, expected {expected!r}")

for pkg_id in package_ids:
    csproj = root / "src" / pkg_id / f"{pkg_id}.csproj"
    if not csproj.is_file():
        errors.append(f"missing project file: {csproj}")
        continue
    tree = ET.parse(csproj)
    found_id = None
    for elem in tree.getroot().iter():
        if elem.tag.split("}")[-1] == "PackageId":
            found_id = (elem.text or "").strip()
            break
    if found_id != pkg_id:
        errors.append(f"{csproj} <PackageId> is {found_id!r}, expected {pkg_id!r}")

if errors:
    raise SystemExit("ERROR: version/project mismatch:\n  - " + "\n  - ".join(errors))
PY
    return 0
  fi

  local props_ver client_ver
  props_ver="$(sed -n 's:.*<Version>\([^<]*\)</Version>.*:\1:p' "$ROOT/Directory.Build.props" | head -n 1)"
  client_ver="$(sed -n 's/.*public const string Version = "\([^"]*\)";.*/\1/p' "$ROOT/src/GodelGate/GateClient.cs" | head -n 1)"
  [ "$props_ver" = "$expected_version" ] || die "Directory.Build.props <Version> is '$props_ver', expected '$expected_version'"
  [ "$client_ver" = "$expected_version" ] || die "src/GodelGate/GateClient.cs Version is '$client_ver', expected '$expected_version'"
}

run_restore_and_tests() {
  local skip_tests="$1"

  log "Restoring solution packages (--locked-mode)"
  (cd "$ROOT" && dotnet restore GodelGate.slnx --locked-mode)

  if [ "$skip_tests" -eq 0 ]; then
    TEST_GGATE_HOME="$(mktemp -d "${TMPDIR:-/tmp}/ggate-dotnet-test-home-XXXXXX")"
    log "Running dotnet test suite (Release)"
    (
      cd "$ROOT"
      unset GGATE_CONFIG GGATE_CONSOLE_URL GGATE_API_KEY
      GGATE_HOME="$TEST_GGATE_HOME" dotnet test GodelGate.slnx -c Release --no-restore
    )
  else
    log "Skipping tests (--skip-tests)"
  fi
}

pack_packages() {
  local stage_dir="$1"
  local pkg_id

  log "Packing NuGet packages into staging directory"
  for pkg_id in "${PACKAGE_IDS[@]}"; do
    (cd "$ROOT" && dotnet pack "src/$pkg_id/$pkg_id.csproj" -c Release --no-restore -o "$stage_dir")
  done
}

verify_built_packages() {
  local stage_dir="$1"
  local expected_version="$2"

  log "Verifying built .nupkg archives and embedded versions"
  if command -v python3 >/dev/null 2>&1; then
    python3 - "$stage_dir" "$expected_version" "${PACKAGE_IDS[@]}" <<'PY'
import pathlib
import sys
import xml.etree.ElementTree as ET
import zipfile

stage = pathlib.Path(sys.argv[1])
expected = sys.argv[2]
package_ids = sys.argv[3:]

expected_files = sorted(f"{pkg_id}.{expected}.nupkg" for pkg_id in package_ids)
actual_files = sorted(p.name for p in stage.iterdir() if p.is_file())
if actual_files != expected_files:
    raise SystemExit(
        f"ERROR: unexpected build output in {stage}: {actual_files} != {expected_files}"
    )

for pkg_id in package_ids:
    nupkg_name = f"{pkg_id}.{expected}.nupkg"
    nupkg_path = stage / nupkg_name
    with zipfile.ZipFile(nupkg_path) as zf:
        names = set(zf.namelist())
        nuspec_name = f"{pkg_id}.nuspec"
        if nuspec_name not in names:
            raise SystemExit(f"ERROR: missing {nuspec_name} inside {nupkg_name}")
        for tfm in ("net8.0", "net10.0"):
            dll_member = f"lib/{tfm}/{pkg_id}.dll"
            if dll_member not in names:
                raise SystemExit(f"ERROR: missing {dll_member} inside {nupkg_name}")

        root = ET.fromstring(zf.read(nuspec_name))
        meta = None
        for child in root:
            if child.tag.split("}")[-1] == "metadata":
                meta = child
                break
        if meta is None:
            raise SystemExit(f"ERROR: missing <metadata> in {nupkg_name}:{nuspec_name}")

        nuspec_id = nuspec_ver = None
        deps = []
        for elem in meta:
            tag = elem.tag.split("}")[-1]
            if tag == "id":
                nuspec_id = (elem.text or "").strip()
            elif tag == "version":
                nuspec_ver = (elem.text or "").strip()
            elif tag == "dependencies":
                for dep in elem.iter():
                    if dep.tag.split("}")[-1] == "dependency":
                        deps.append((dep.attrib.get("id"), dep.attrib.get("version")))

        if nuspec_id != pkg_id:
            raise SystemExit(f"ERROR: {nupkg_name} nuspec id is {nuspec_id!r}, expected {pkg_id!r}")
        if nuspec_ver != expected:
            raise SystemExit(f"ERROR: {nupkg_name} nuspec version is {nuspec_ver!r}, expected {expected!r}")

        if pkg_id != "GodelGate":
            gate_deps = [ver for dep_id, ver in deps if dep_id == "GodelGate"]
            if not gate_deps or any(ver != expected for ver in gate_deps):
                raise SystemExit(
                    f"ERROR: {nupkg_name} GodelGate dependency versions {gate_deps!r} != {expected!r}"
                )
PY
    return 0
  fi

  command -v unzip >/dev/null 2>&1 || die "python3 or unzip is required to inspect .nupkg archives"
  local pkg_id nupkg_path nuspec
  for pkg_id in "${PACKAGE_IDS[@]}"; do
    nupkg_path="$stage_dir/${pkg_id}.${expected_version}.nupkg"
    [ -f "$nupkg_path" ] || die "missing expected package: $nupkg_path"
    nuspec="$(unzip -p "$nupkg_path" "${pkg_id}.nuspec")"
    printf '%s' "$nuspec" | grep -q "<id>${pkg_id}</id>" || die "$nupkg_path missing <id>${pkg_id}</id>"
    printf '%s' "$nuspec" | grep -q "<version>${expected_version}</version>" || die "$nupkg_path missing <version>${expected_version}</version>"
  done
}

main() {
  local raw_tag=""
  local repo=""
  local out_dir=""
  local skip_tests=0
  local build_only=0
  local dry_run=0
  local create_release=0
  local draft=0
  local prerelease=0
  local target=""
  local title=""
  local notes=""
  local has_notes=0
  local notes_file=""

  while [ "$#" -gt 0 ]; do
    case "$1" in
      --repo)
        [ "$#" -ge 2 ] || die "--repo requires a value"
        repo="$2"
        shift 2
        ;;
      --out-dir)
        [ "$#" -ge 2 ] || die "--out-dir requires a value"
        out_dir="$(resolve_caller_path "$2")"
        shift 2
        ;;
      --skip-tests)
        skip_tests=1
        shift
        ;;
      --build-only)
        build_only=1
        shift
        ;;
      --dry-run)
        dry_run=1
        shift
        ;;
      --create)
        create_release=1
        shift
        ;;
      --draft)
        draft=1
        shift
        ;;
      --prerelease)
        prerelease=1
        shift
        ;;
      --target)
        [ "$#" -ge 2 ] || die "--target requires a value"
        target="$2"
        shift 2
        ;;
      --title)
        [ "$#" -ge 2 ] || die "--title requires a value"
        title="$2"
        shift 2
        ;;
      --notes)
        [ "$#" -ge 2 ] || die "--notes requires a value"
        notes="$2"
        has_notes=1
        shift 2
        ;;
      --notes-file)
        [ "$#" -ge 2 ] || die "--notes-file requires a value"
        notes_file="$(resolve_caller_path "$2")"
        [ -f "$notes_file" ] || die "notes file not found: $notes_file"
        shift 2
        ;;
      --generate-notes)
        shift
        ;;
      -h|--help)
        usage
        exit 0
        ;;
      -*)
        die "unknown option: $1 (see --help)"
        ;;
      *)
        [ -z "$raw_tag" ] || die "unexpected extra argument: $1"
        raw_tag="$1"
        shift
        ;;
    esac
  done

  [ -n "$raw_tag" ] || {
    usage >&2
    exit 2
  }

  local version tag
  if [[ "$raw_tag" =~ ^v?([0-9]+\.[0-9]+\.[0-9]+([.-]?[0-9A-Za-z.-]+)?)$ ]]; then
    version="${BASH_REMATCH[1]}"
    tag="v${version}"
  else
    die "invalid release tag '$raw_tag' (expected e.g. v0.6.0 or 0.6.0)"
  fi

  if [ -z "$repo" ]; then
    repo="$(infer_repo)"
  fi

  if [ -n "$(git -C "$ROOT" status --porcelain 2>/dev/null || true)" ]; then
    warn "git working tree has uncommitted changes"
  fi

  log "Checking repository version matches $version ($tag)"
  check_source_versions "$version"

  command -v dotnet >/dev/null 2>&1 || die "dotnet SDK is required (see README.md for .NET 10 SDK instructions)"
  [ -f "$ROOT/GodelGate.slnx" ] || die "missing $ROOT/GodelGate.slnx"

  run_restore_and_tests "$skip_tests"

  STAGE_DIR="$(mktemp -d "${TMPDIR:-/tmp}/ggate-dotnet-release-XXXXXX")"
  pack_packages "$STAGE_DIR"
  verify_built_packages "$STAGE_DIR" "$version"

  local nupkg_names=()
  local pkg_id
  while IFS= read -r pkg_id; do
    [ -n "$pkg_id" ] && nupkg_names+=("${pkg_id}.${version}.nupkg")
  done < <(printf '%s\n' "${PACKAGE_IDS[@]}" | LC_ALL=C sort)

  log "Generating and verifying SHA256SUMS"
  (
    cd "$STAGE_DIR"
    LC_ALL=C sha256_entries "${nupkg_names[@]}" > SHA256SUMS
    sha256_verify SHA256SUMS
  )

  local assets=()
  local name
  for name in "${nupkg_names[@]}"; do
    assets+=("$STAGE_DIR/$name")
  done
  assets+=("$STAGE_DIR/SHA256SUMS")

  if [ "$build_only" -eq 1 ] && [ -z "$out_dir" ]; then
    out_dir="$ROOT/artifacts/release-$tag"
  fi

  if [ -n "$out_dir" ]; then
    mkdir -p "$out_dir"
    cp "${assets[@]}" "$out_dir/"
    log "Copied assets to $out_dir"
  fi

  printf '\nPrepared release assets for %s (%s):\n' "$tag" "$repo"
  cat "$STAGE_DIR/SHA256SUMS"

  if [ "$build_only" -eq 1 ]; then
    log "Build-only mode complete"
    return 0
  fi

  if [ "$dry_run" -eq 1 ]; then
    if command -v gh >/dev/null 2>&1 && gh auth status >/dev/null 2>&1; then
      if gh release view "$tag" --repo "$repo" >/dev/null 2>&1; then
        log "DRY RUN: release '$tag' exists in '$repo'; would run:"
        printf '  gh release upload %q' "$tag"
        for name in "${nupkg_names[@]}" "SHA256SUMS"; do
          printf ' %q' "$name"
        done
        printf ' --repo %q --clobber\n' "$repo"
      elif [ "$create_release" -eq 1 ]; then
        log "DRY RUN: release '$tag' does not exist in '$repo'; would run:"
        printf '  gh release create %q' "$tag"
        for name in "${nupkg_names[@]}" "SHA256SUMS"; do
          printf ' %q' "$name"
        done
        printf ' --repo %q --title %q\n' "$repo" "${title:-$tag}"
      else
        warn "DRY RUN: release '$tag' was not found in '$repo' (create it first or pass --create)"
        printf '  gh release upload %q' "$tag"
        for name in "${nupkg_names[@]}" "SHA256SUMS"; do
          printf ' %q' "$name"
        done
        printf ' --repo %q --clobber\n' "$repo"
      fi
    else
      log "DRY RUN: gh CLI unavailable or unauthenticated; planned upload:"
      printf '  gh release upload %q' "$tag"
      for name in "${nupkg_names[@]}" "SHA256SUMS"; do
        printf ' %q' "$name"
      done
      printf ' --repo %q --clobber\n' "$repo"
    fi
    return 0
  fi

  command -v gh >/dev/null 2>&1 || die "gh CLI is required to upload release assets"
  gh auth status >/dev/null 2>&1 || die "gh CLI is not authenticated (run 'gh auth login' or set GITHUB_TOKEN)"

  local release_check release_rc
  set +e
  release_check="$(gh release view "$tag" --repo "$repo" --json url,isDraft 2>&1)"
  release_rc=$?
  set -e

  if [ "$release_rc" -eq 0 ]; then
    log "Uploading assets to existing release $tag in $repo"
    gh release upload "$tag" "${assets[@]}" --repo "$repo" --clobber
  elif [[ "$release_check" == *"release not found"* ]]; then
    if [ "$create_release" -ne 1 ]; then
      die "release '$tag' does not exist in '$repo'. Create it on GitHub first, or re-run with --create."
    fi
    local create_args=("$tag" --repo "$repo" --title "${title:-$tag}")
    [ "$draft" -eq 1 ] && create_args+=(--draft)
    [ "$prerelease" -eq 1 ] && create_args+=(--prerelease)
    [ -n "$target" ] && create_args+=(--target "$target")
    if [ -n "$notes_file" ]; then
      create_args+=(--notes-file "$notes_file")
    elif [ "$has_notes" -eq 1 ]; then
      create_args+=(--notes "$notes")
    else
      create_args+=(--generate-notes)
    fi
    log "Creating release $tag in $repo and uploading assets"
    gh release create "${create_args[@]}" "${assets[@]}"
  else
    die "failed to query release '$tag' in '$repo': $release_check"
  fi

  log "Uploaded assets to https://github.com/$repo/releases/tag/$tag"
}

main "$@"
