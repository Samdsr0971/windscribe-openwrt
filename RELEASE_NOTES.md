# Windscribe for OpenWrt v1.0.1

موتور Windscribe برای OpenWrt/Kwrt روی NanoPi R2S (aarch64)، ساخته‌شده توسط Samdsr0971.

- لاگین با اکانت Windscribe (با پشتیبانی 2FA) و لیست واقعی سرورها از API رسمی
- پروتکل‌ها: WireGuard، OpenVPN UDP، OpenVPN TCP، Stealth، WStunnel
- IKEv2 پیاده‌سازی نشده است (روی OpenWrt عملی نیست)
- پنل LuCI در Services → Windscribe برای لاگین، انتخاب سرور/پروتکل/پورت و اتصال
- ترافیک LAN از مسیر پیش‌فرض تونل رد می‌شود

فایل این Release: `luci-app-windscribe_1.0.0_aarch64_generic.ipk`
(نسخه داخل پکیج 1.0.0 و معماری آن aarch64_generic است؛ برچسب Release نسخه v1.0.1 است.)

نصب: `opkg install luci-app-windscribe_1.0.0_aarch64_generic.ipk`

پیش‌نیاز: kmod-wireguard, wireguard-tools, openvpn-openssl, ca-bundle, jsonfilter

SHA-256 فایل: `88a1eaaf1891792846c7a6b3c63fe1a77316bcbfcf535f771a9fa3ced4fc0ff7`

⚠️ هنوز روی برد واقعی تست نشده است؛ اولین تست با رضا است. کنار Narcic فقط با بکاپ تنظیمات و تست یکی‌یکی نصب شود، چون می‌تواند با گارد/مسیریابی فعلی تداخل کند.
