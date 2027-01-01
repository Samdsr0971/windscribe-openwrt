#!/bin/sh
# Build windscribe-openwrt ipk for aarch64 (NanoPi R2S, OpenWrt/Kwrt 25.12).
set -e
VERSION="${VERSION:-1.0.0}"
ARCH="${ARCH:-aarch64_cortex-a53}"
cd "$(dirname "$0")"
rm -rf build && mkdir -p build/data/usr/bin build/control
cd engine
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o ../build/data/usr/bin/windscribe-ctl .
cd ..
cp -r files/etc files/usr files/www build/data/ 2>/dev/null || true
# files/usr/bin is empty in git; the binary above is the real one.
chmod 755 build/data/usr/bin/windscribe-ctl build/data/etc/init.d/windscribe build/data/usr/libexec/rpcd/windscribe 2>/dev/null || true
cat > build/control/control <<CTRL
Package: luci-app-windscribe
Version: $VERSION
Architecture: $ARCH
Maintainer: Samdsr0971
Depends: kmod-wireguard, wireguard-tools, openvpn-openssl, ca-bundle, jsonfilter
Section: net
Priority: optional
Description: Windscribe engine for OpenWrt: account login, server list,
 WireGuard, OpenVPN UDP/TCP, Stealth and WStunnel, LuCI panel.
CTRL
cat > build/control/conffiles <<'CONF'
/etc/config/windscribe
CONF
cat > build/control/postinst <<'POST'
#!/bin/sh
[ -n "$IPKG_INSTROOT" ] || {
	/etc/init.d/rpcd restart
	rm -f /tmp/luci-indexcache
}
exit 0
POST
chmod 755 build/control/postinst
# ipk = ar archive: debian-binary, control.tar.gz, data.tar.gz
echo "2.0" > build/debian-binary
tar --numeric-owner --owner=0 --group=0 -czf build/control.tar.gz -C build/control .
tar --numeric-owner --owner=0 --group=0 -czf build/data.tar.gz -C build/data .
OUT="luci-app-windscribe_${VERSION}_${ARCH}.ipk"
(cd build && tar --numeric-owner --owner=0 --group=0 -czf "../$OUT" ./debian-binary ./control.tar.gz ./data.tar.gz)
echo "built $OUT"
ls -lh "$OUT"
