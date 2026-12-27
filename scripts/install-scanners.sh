#!/bin/sh
# Installs nmap, nuclei, nikto and sqlmap into the container image, see ISHASTRA_EXTERNAL_SCANNERS in the Dockerfile.
# With the argument "nuclei" only that one: the licenses of the others limit passing them on, see THIRD_PARTY_NOTICES.md.
# Everything from outside the Alpine packages has a fixed version and checksum. To update one, change both.
set -eu

NUCLEI=3.11.1
TEMPLATES=10.5.4
SQLMAP=1.10.12
case "$(uname -m)" in
  x86_64) ARCH=amd64 NUCLEI_SHA256=ea63d4ae232808cd7c6bc00d0142428e231fab59dae01042246097d195835ab6 ;;
  aarch64) ARCH=arm64 NUCLEI_SHA256=8044e3d9768ba0a744b2872c1a87e813006f013da97ca9f50f7661a4203bec07 ;;
  *) echo "nuclei is not available for $(uname -m)" >&2; exit 1 ;;
esac

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
fetch() { # fetch <file> <sha256> <url>
  wget -q -O "$WORK/$1" "$3"
  echo "$2  $WORK/$1" | sha256sum -c -
}

fetch nuclei.zip "$NUCLEI_SHA256" "https://github.com/projectdiscovery/nuclei/releases/download/v$NUCLEI/nuclei_${NUCLEI}_linux_$ARCH.zip"
unzip -q "$WORK/nuclei.zip" nuclei -d /usr/local/bin
unzip -q "$WORK/nuclei.zip" LICENSE.md -d /opt/nuclei-license

# Only the HTTP templates: the others open connections that the scope proxy cannot see.
fetch templates.tgz 403b5f3f23386ff59f044f374206125f75d8f777af844c53af12e498a8dc88e2 "https://github.com/projectdiscovery/nuclei-templates/archive/refs/tags/v$TEMPLATES.tar.gz"
mkdir -p /opt/nuclei-templates
tar xzf "$WORK/templates.tgz" -C /opt/nuclei-templates --strip-components=1 "nuclei-templates-$TEMPLATES/http" "nuclei-templates-$TEMPLATES/helpers" "nuclei-templates-$TEMPLATES/LICENSE.md"

chmod 755 /usr/local/bin/nuclei
[ "${1:-}" != nuclei ] || exit 0

apk add --no-cache nmap nmap-scripts nikto perl-net-ssleay perl-xml-writer python3
ln -s /usr/bin/nikto.pl /usr/local/bin/nikto

fetch sqlmap.whl ed4d729181cfcf7dd3ebc4d3a18d7845aef346e7eeca1159e54e04d0812f58e8 "https://files.pythonhosted.org/packages/a4/bb/10a5e24cf2facd1f07b25d9a24b36d9effa338e8e68feaa52b5dac14d7b4/sqlmap-$SQLMAP-py2.py3-none-any.whl"
unzip -q "$WORK/sqlmap.whl" -d /opt/sqlmap
printf '#!/bin/sh\nexec python3 /opt/sqlmap/sqlmap/sqlmap.py "$@"\n' > /usr/local/bin/sqlmap
chmod 755 /usr/local/bin/sqlmap
