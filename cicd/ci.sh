#!/bin/bash
# ------------------------------------------------------------------------
set -euxo pipefail


#
# Run all commands from the repository root!
# (That's the directory above the one with this script :)
# ------------------------------------------------------------------------
#
cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")/.."


#
# Build
# ------------------------------------------------------------------------
dotnet restore andalus.slnx --packages .nuget
dotnet build   andalus.slnx -c Release --no-restore

failed=()


#
# Format: whitespace, code style and analyzers, as set in .editorconfig.
# To fix locally: dotnet format andalus.slnx
# ------------------------------------------------------------------------
dotnet format andalus.slnx --verify-no-changes --no-restore \
  || failed+=( "dotnet format" )


#
# Test: every test project in the solution, each with its own results.
# A failing step does not stop the others; the script fails at the end.
# ------------------------------------------------------------------------
rm -rf ./TestResults

while IFS= read -r proj; do
  name=$(basename "$proj" .csproj)

  dotnet test --project "$proj" -c Release --no-build \
    --results-directory "TestResults/$name" \
    --coverage \
    --coverage-output-format cobertura \
    --coverage-output coverage.cobertura.xml \
    --report-xunit-junit \
    --report-xunit-junit-filename test-results.junit.xml \
    || failed+=( "$name" )
done < <( grep -o 'Path="[^"]*\.Tests\.csproj"' andalus.slnx | cut -d '"' -f 2 )

if (( ${#failed[@]} > 0 )); then
  echo "$0: failed: ${failed[*]}" >&2
  exit 1
fi

# eof
