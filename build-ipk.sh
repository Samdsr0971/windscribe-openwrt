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
chmod 755 build/data/usr/bin/windscribe-ctl build/data/etc/init.d/windscribe build/data/usr/libexec/rpcd/windscribe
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
echo "2.0" > build/debian-binary
(cd build/control && tar czf ../control.tar.gz .)
(cd build/data && tar czf ../data.tar.gz .)
OUT="luci-app-windscribe_${VERSION}_${ARCH}.ipk"
(cd build && ar rcs "../$OUT" debian-binary control.tar.gz data.tar.gz)
echo "built $OUT"
ls -l "$OUT"
