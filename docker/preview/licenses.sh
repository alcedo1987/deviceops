#!/bin/bash
# Run in the builder with the same target and tags as device-ctl.
set -euo pipefail
mkdir -p /licenses/{go,modules,debian}
cd /licenses/debian
ln -s /usr/share/doc packages
ln -s /usr/share/common-licenses common-licenses
cp /usr/share/doc/ca-certificates/copyright ca-certificates.copyright
cd - >/dev/null

goroot=$(go env GOROOT)
cp "$goroot"/{LICENSE,PATENTS,VERSION} /licenses/go/
(cd "$goroot/src" && find vendor -type f \( -name LICENSE -o -name PATENTS -o -name 'NOTICE*' \) \
    -exec cp --parents -t /licenses/go/ {} +)

# The main module and the repository's protectedproto replacement use /licenses/LICENSE.
go list -mod=readonly -deps -f \
  '{{with .Module}}{{if and (not .Main) (ne .Path "github.com/QF1987/deviceops-protected-proto")}}{{.Path}}@{{.Version}} {{.Dir}}{{end}}{{end}}' \
  ./cmd/device-ctl | sed '/^$/d' | sort -u > /tmp/modules
while read -r module dir; do
  dest=/licenses/modules/$module
  mkdir -p "$dest"
  (cd "$dir" && find . -type f \( -name 'LICENSE*' -o -name 'LICENCE*' -o -name 'NOTICE*' \
      -o -name COPYING -o -name PATENTS -o -name AUTHORS \) ! -name '*.go' \
      -exec cp --parents -t "$dest" {} +)
  compgen -G "$dest/LICEN[SC]E*" >/dev/null || { echo "Missing license for $module" >&2; exit 1; }
done < /tmp/modules
cut -d' ' -f1 /tmp/modules > /licenses/modules.txt
go version -m /device-ctl | awk '$1 == "dep" && $2 != "github.com/QF1987/deviceops-protected-proto" {print $2 "@" $3}' \
  | sort -u | diff -u /licenses/modules.txt -
