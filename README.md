# Windscribe for OpenWrt

Windscribe engine for OpenWrt/Kwrt on NanoPi R2S (aarch64, musl), by Samdsr0971.

Original Go implementation (`engine/`) talking to the official Windscribe
API (Session, server list, PortMap, WgConfigs/init, ServerConfigs,
ServerCredentials), driving kernel WireGuard and system OpenVPN.

Stealth = OpenVPN TCP in a TLS tunnel; WStunnel = OpenVPN TCP in a WebSocket.

IKEv2 is not implemented.

## Build

`./build-ipk.sh` produces `luci-app-windscribe_1.0.0_aarch64_generic.ipk`.

GitHub Actions builds, mock-tests and publishes the Release.

## Use

Install the ipk, open LuCI → Services → Windscribe, log in with your
Windscribe account, pick a server and protocol, Connect.

CLI: `windscribe-ctl login|locations|status|connect|disconnect`.

Later this package will be integrated into the Kwrt firmware project;
for now it is built and tested separately.

Not yet tested on real hardware.
