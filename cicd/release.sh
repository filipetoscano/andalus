#!/bin/bash
# ------------------------------------------------------------------------
set -euo pipefail

die() { echo "$0: $*" >&2; exit 111; }


#
# Ensure env
# Before tracing (set -x) is on: tracing would print the API key.
# ------------------------------------------------------------------------
if [ -z "${GITHUB_REF:-}" ];   then die "GITHUB_REF is not set"; fi
if [ -z "${NUGET_APIKEY:-}" ]; then die "NUGET_APIKEY is not set"; fi

if [[ ${GITHUB_REF} != refs/tags/v* ]]; then die "Script only works for tags"; fi

set -x


#
# Run all commands from the repository root!
# (That's the directory above the one with this script :)
# ------------------------------------------------------------------------
#
cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.."


#
# Version, from the tag
# ------------------------------------------------------------------------
export VERSION=${GITHUB_REF##*/v}
echo "${VERSION}"


#
# Build
# ------------------------------------------------------------------------

dotnet restore andalus.slnx
dotnet build   andalus.slnx -c Release --no-restore -p:Version="${VERSION}"
dotnet test    --solution andalus.slnx -c Release --no-build


#
# Publish to nuget.org
# ------------------------------------------------------------------------

rm -rf nupkg
mkdir -p nupkg

# Packs every project with IsPackable=true (false by default, in Directory.Build.props)
dotnet pack andalus.slnx -c Release --no-restore --no-build -o nupkg -p:Version="${VERSION}"

# Do not trace the API key into the log.
# --skip-duplicate: a re-run, after a failed or partial push, publishes the
# packages still missing instead of failing on those already on nuget.org.
set +x
dotnet nuget push "nupkg/*.nupkg" --api-key "${NUGET_APIKEY}" --source https://api.nuget.org/v3/index.json --skip-duplicate

# The GitHub release is created by the workflow, in a step of its own: so
# that its token, which can write to the repository, is not visible to the
# build and tests above.

# eof
