#!/bin/bash
# ------------------------------------------------------------------------
set -euxo pipefail

die() { echo "$0: $*" >&2; exit 111; }


#
# Run all commands from the repository root!
# (That's the directory above the one with this script :)
# ------------------------------------------------------------------------
#
cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.."


#
# Ensure env
# ------------------------------------------------------------------------
if [ -z "${GITHUB_REF:-}" ];   then die "GITHUB_REF is not set"; fi
if [ -z "${NUGET_APIKEY:-}" ]; then die "NUGET_APIKEY is not set"; fi

if [[ ${GITHUB_REF} != refs/tags/v* ]]; then die "Script only works for tags"; fi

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

# Do not trace the API key into the log
set +x
dotnet nuget push "nupkg/*.nupkg" --api-key "${NUGET_APIKEY}" --source https://api.nuget.org/v3/index.json

# eof
