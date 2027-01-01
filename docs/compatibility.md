# Xray-core Compatibility

HexRift generates Xray JSON configs targeting a moving window of [Xray-core](https://github.com/XTLS/Xray-core) releases. Because Xray-core periodically renames or drops legacy JSON fields, match your HexRift release to the Xray-core version deployed on your **servers** (exit nodes, hub nodes, and portals).

Check what your installed CLI targets at any time:

```bash
hexrift --version
# hexrift 0.13.6 (xray-core server >=26.10.21, tested 26.12.31)
```

## How bounds work

These bounds apply to generated **server** `config.json` files (not end-user client apps; see [Client apps & share URLs](#client-apps-share-urls) below):

- **Minimum (`min`)**: earliest Xray-core release that understands every JSON field HexRift emits for the full server feature set. Nodes running an older Xray-core will fail to load configs that use those features.
- **Tested (`tested`)**: highest Xray-core release verified against generated server configs. Newer Xray-core releases usually work until upstream removes a deprecated field.
- **Maximum (`max`)**: only added retroactively to older HexRift lines once a newer Xray-core release breaks them.

Both `XRAY_MIN_VERSION` and `XRAY_TESTED_VERSION` live in `hexrift/constants.py` as the single source of truth for the current release. Every generated node and portal `config.json` also embeds Xray-core's native `"version": {"min": "<XRAY_MIN_VERSION>"}` block so older Xray binaries fail fast with a clear version error on startup.

## Compatibility matrix

| HexRift | Xray-core | Notes |
|---------|-----------|-------|
| `>= 0.13.6` | `>= 26.10.21` (tested `26.12.31`) | Flat VLESS outbound settings (required since `26.12.22`); XDNS grouped `domains: [{"names": ...}]` (`26.10.21+`) |
| `0.13.3` - `0.13.5` | `26.10.21` - `26.11.9` | XDNS grouped `domains` (`26.10.21+`) and `freedom` `domainStrategy` in `sockopt`; emitted legacy VLESS `vnext` (removed in `26.12.22`) |
| `0.12.1` - `0.13.2` | `26.9.8` - `26.9.9` | Hysteria `disableChromeParrot` (`26.9.8+`); flat XDNS `domains: [...]` (replaced in `26.9.30` / `26.10.21`; up to `26.11.9` without XDNS) |
| `0.11.1` - `0.12.0` | `26.5.3` - `26.9.9` | Portal `direct` `finalRules` (`26.5.3+`) and `0.12.0` Hysteria 2 (`26.3.23+`); flat XDNS `domains: [...]` (up to `26.11.9` without XDNS) |
| `0.8.0` - `0.11.0` | `26.3.23` - `26.9.9` | WireGuard + flat XDNS `domains: [...]` (`26.1.31+`, broken in `26.9.30`); portal `reverse.sniffing` (`26.3.23+`; up to `26.11.9` without XDNS) |
| `0.7.0` - `0.7.1` | `26.3.23` - `26.11.9` | Added `gen-portal` with VLESS `reverse.sniffing` (`26.3.23+`); emitted legacy VLESS `vnext` (removed in `26.12.22`) |
| `0.6.0` | `26.1.31` - `26.11.9` | Migrated hub portals to VLESS client `reverse` (`25.9.10+`); CDN `xPaddingObfsMode` (`26.1.31+`); emitted legacy VLESS `vnext` (removed in `26.12.22`) |
| `0.3.0` - `0.5.2` | `26.1.31` - `26.4.17` | CDN `xPaddingObfsMode` (`26.1.31+`); emitted legacy top-level `reverse` for portals (removed in `26.4.25`; up to `26.11.9` without portals) |
| `0.1.0` - `0.2.1` | `25.12.1` - `26.4.17` | `dns.enableParallelQuery` (`25.12.1+`), `vlessRoute` & `mlkem768` (`25.8.29+`), share URLs use `uplinkHTTPMethod` (`26.1.31+`); legacy top-level `reverse` (removed in `26.4.25`; up to `26.11.9` without portals) |

!!! note
    Bounds assume the full feature set (XDNS, Hysteria 2, portals, VLESS+Reality/XHTTP). Topologies that do not enable a newer feature (for example, nodes without XDNS) may load on an earlier Xray-core release, though HexRift only supports the full-feature range above.

## Feature floor (current release)

Key Xray-core schema milestones that determine the current `min` (`26.10.21`) and upcoming deprecations to watch:

| Feature emitted by HexRift | Xray-core minimum | Status in `26.12.31` |
|----------------------------|-------------------|----------------------|
| XDNS `domains: [{"names": [...]}]` | `26.10.21` | Current (pins `XRAY_MIN_VERSION`) |
| Hysteria `disableChromeParrot` | `26.9.8` | Current |
| Portal `direct` outbound `finalRules` | `26.5.3` | Deprecated in `26.12.22` (renamed to `firewall`; migrating will bump `min` to `26.12.22`) |
| Hysteria 2 inbound/outbound & `quicParams` | `26.3.23` | Current |
| Portal VLESS outbound `reverse.sniffing` | `26.3.23` | Current |
| XHTTP `uplinkHTTPMethod` / `xPaddingObfsMode` | `26.1.31` | Current |
| TLS `pinnedPeerCertSha256` | `26.1.13` | Current |
| Flat VLESS outbound settings | `25.9.10` | Required since `26.12.22` (`vnext` removed) |

## Client apps & share URLs

Outputs from `hexrift share` are consumed by client apps (v2rayNG, Happ, Hiddify, WireGuard, etc.), whose own bundled core versions and URL parsers differ from server Xray-core:

- **VLESS (`vless://`, direct & CDN)**: requires a client whose Xray-core supports `mlkem768x25519plus` encryption (`>= 25.8.29`) and XHTTP `extra` options such as `uplinkHTTPMethod` / `xPaddingObfsMode` (`>= 26.1.31`). Server-only schema changes (like XDNS `domains` or flat outbound settings) do not affect share URLs.
- **Hysteria 2 (`hysteria2://`)**: standard Hysteria 2 URI with `pinSHA256` / `salamander`; independent of server Xray-core versions (use `key_type: ecdsa-p256` on hub listeners if Xray-based clients dial them).
- **WireGuard (`--wg`)**: standard WireGuard `.conf`; independent of Xray-core versions.
