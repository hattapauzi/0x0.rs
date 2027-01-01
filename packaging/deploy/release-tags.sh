#!/usr/bin/env bash
# Prints the image tags to publish for a release, one per line, the exact version first.
#
#   release-tags.sh <version>           existing releases: the v* tags of the Git repository here
#   release-tags.sh --stdin <version>   existing releases: v* tags from standard input
#
# A stable release from 1.0.0 on also gets X.Y, X and latest, each only if no newer stable
# release already holds it. 0.y.z and pre-releases never move a tag.
set -euo pipefail

die() {
  echo "release-tags: $*" >&2
  exit 1
}

num='(0|[1-9][0-9]*)'
id='(0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)'

stdin=""
[[ ${1-} != --stdin ]] || { stdin=1; shift; }
[[ $# == 1 ]] || die "usage: release-tags.sh [--stdin] <version>"
version="$1"
[[ $version =~ ^$num\.$num\.$num(-$id(\.$id)*)?$ ]] || die "not a semantic version (X.Y.Z or X.Y.Z-prerelease): $version"
major="${BASH_REMATCH[1]}" minor="${BASH_REMATCH[2]}" prerelease="${BASH_REMATCH[4]}"

if [[ -n $stdin ]]; then tags="$(cat)"; else tags="$(git tag -l 'v*')"; fi

echo "$version"
[[ $major != 0 && -z $prerelease ]] || exit 0

# Other tags (pre-releases, v1.0, v1.08.0) are not stable releases and do not count.
stable="$(echo "$version"; sed -nE "s/^v($num\.$num\.$num)\$/\1/p" <<<"$tags")"
newest() { grep -E "^$1" <<<"$stable" | sort -V | tail -n 1; } # the newest release X.Y.Z starting so

[[ $(newest "$major\.$minor\.") != "$version" ]] || echo "$major.$minor"
[[ $(newest "$major\.") != "$version" ]] || echo "$major"
[[ $(newest "") != "$version" ]] || echo latest
