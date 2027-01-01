# Changelog

## [0.13.7](https://github.com/wlix13/HexRift/compare/v0.13.6...v0.13.7) (2027-01-01)


### Features

* **cli:** expose Xray-core compatibility constants and docs ([83174b5](https://github.com/wlix13/HexRift/commit/83174b530482cd5781fbef09f438fb5fdfa8b1a4))
* **render:** emit native Xray min version block in generated configs ([6f4cdbd](https://github.com/wlix13/HexRift/commit/6f4cdbd969b8abdbc9d7f9870c7ff6a91fcaaee0))


### Bug Fixes

* **derive:** preserve backup prefix on outbound and fallback tags ([c8295ed](https://github.com/wlix13/HexRift/commit/c8295ed920d47f9b909ade19f7836cea89c079b2))
* **inbounds:** bind wireguard, xdns, and mixed dual-stack when ipv6 is enabled ([783f19d](https://github.com/wlix13/HexRift/commit/783f19df1a60619569547913f3cc8a69081f09bd))
* **inbounds:** drop hardcoded ip and dead allowTransparent on mixed inbound ([8ab8680](https://github.com/wlix13/HexRift/commit/8ab86807baacdc03d0b4e19e7148022adb6ed0b0))
* **render:** enable happyEyeballs with UseIP on direct and TCP outbounds ([2a22951](https://github.com/wlix13/HexRift/commit/2a22951c3ecc928ffb0afac49376ba38cc901b39))
* **schema:** match Xray decimal multipliers in bandwidth validation ([2fee2e1](https://github.com/wlix13/HexRift/commit/2fee2e10fc1b505d41814f22798621010624973e))
* **schema:** validate wireguard overlay during schema validation ([f544f85](https://github.com/wlix13/HexRift/commit/f544f85c886f27e60d2122ca38a95474ac09e338))
* **xhttp:** flatten settings and correct xmux emitting ([d274cb1](https://github.com/wlix13/HexRift/commit/d274cb14bd6604c990941439f90a216bd42c3643))


### Documentation

* **readme:** add Xray-core compatibility and CI status badges ([7c02eb0](https://github.com/wlix13/HexRift/commit/7c02eb04cd7a8e899a2a40a6509e08d8abf20752))

## [0.13.6](https://github.com/wlix13/HexRift/compare/v0.13.5...v0.13.6) (2026-12-23)


### Bug Fixes

* **links:** use flat settings for VLESS outbounds ([ea494eb](https://github.com/wlix13/HexRift/commit/ea494eb360da113909c86ab5e3e561acecdc61de))

## [0.13.5](https://github.com/wlix13/HexRift/compare/v0.13.4...v0.13.5) (2026-11-21)


### Bug Fixes

* **render:** keep warp outbound dual-stack without host ipv6 ([4b76fc3](https://github.com/wlix13/HexRift/commit/4b76fc33a1daae61d71326c3b1de4362ccb3f894))

## [0.13.4](https://github.com/wlix13/HexRift/compare/v0.13.3...v0.13.4) (2026-11-14)


### Bug Fixes

* **topology:** resolve hysteria listeners the way the render does ([6e2ddb5](https://github.com/wlix13/HexRift/commit/6e2ddb578b74e2634f4ecbd2bb91c29c6b994915))


### Documentation

* **readme:** install from pypi and fix stale usage examples ([b76de61](https://github.com/wlix13/HexRift/commit/b76de615957226149c0f09766f76c401af62a051))

## [0.13.3](https://github.com/wlix13/HexRift/compare/v0.13.2...v0.13.3) (2026-11-10)


### Bug Fixes

* **xray:** pass freedom domainStrategy via sockopt and group xdns domains ([5db41a5](https://github.com/wlix13/HexRift/commit/5db41a514849389e6342b949bcd30382b459cd02))

## [0.13.2](https://github.com/wlix13/HexRift/compare/v0.13.1...v0.13.2) (2026-11-10)


### Features

* **keys:** mask VLESS encryption at render time, keep vision on tcp exits ([f02cf73](https://github.com/wlix13/HexRift/commit/f02cf732011c9907942c04c065cd7d086388cf57))


### Bug Fixes

* **core:** accept a component sequence, not only a list ([c062e9e](https://github.com/wlix13/HexRift/commit/c062e9e3bdc05a3e36940e578db02d7ab76e98d8))
* **links:** follow the exit region transport instead of hardcoding xhttp ([a1e1a6e](https://github.com/wlix13/HexRift/commit/a1e1a6e68d078229a1ac571ce39947e9f13e2cbd))

## [0.13.1](https://github.com/wlix13/HexRift/compare/v0.13.0...v0.13.1) (2026-09-25)


### Bug Fixes

* **render:** drop TCP Fast Open from sockopt and HAProxy binds ([81204d4](https://github.com/wlix13/HexRift/commit/81204d46efab99b4d0008b54b5d46192054af7b9))

## [0.13.0](https://github.com/wlix13/HexRift/compare/v0.12.3...v0.13.0) (2026-09-18)


### ⚠ BREAKING CHANGES

* **schema:** `reality.xhttp_path`, `reality.xhttp_host` and `tls.xhttp_path` are removed. XHTTP settings now live in an `xhttp: {path, host}` block on `defaults.exit`, `defaults.hub`, regions and nodes, overlaid field by field as node > region > defaults. `nodes add --reality-xhttp-path` is renamed to `--xhttp-path` and no longer required with `--reality-dest`.

### Features

* **schema:** add xhttp block beside reality and tls ([9f808f5](https://github.com/wlix13/HexRift/commit/9f808f56fdf1bb6ea792057ef370697fcfd4cea4))


### Documentation

* **schema:** document the xhttp block and its overlay ([d5ba79b](https://github.com/wlix13/HexRift/commit/d5ba79bde26f20c369a85fd0b901837f5c777a39))

## [0.12.3](https://github.com/wlix13/HexRift/compare/v0.12.2...v0.12.3) (2026-09-14)


### Features

* **tls:** serve hub direct inbound over TLS with operator cert ([3c431af](https://github.com/wlix13/HexRift/commit/3c431af97467be9daf7cc0d3794c68aee8921493))


### Bug Fixes

* **inbounds:** order client entries as email, id, flow ([92f79ec](https://github.com/wlix13/HexRift/commit/92f79ecf3dd3b4089140ea7702abc115f215ad6e))


### Documentation

* **tls:** document TLS hubs ([f13a1bf](https://github.com/wlix13/HexRift/commit/f13a1bfdb900a46e0edc1168baa0d13ffac8eae7))

## [0.12.2](https://github.com/wlix13/HexRift/compare/v0.12.1...v0.12.2) (2026-09-08)


### Features

* **schema:** accept regions without nodes, hubs render nothing for them ([d410bff](https://github.com/wlix13/HexRift/commit/d410bffe5b7f9aa413ca2c529779e1a810b7dea8))
* **topology:** add nodes group with list, add and remove commands ([36b9e54](https://github.com/wlix13/HexRift/commit/36b9e54d8d47f759e6626e7563eb118f3f3fd6ea))


### Bug Fixes

* **derive:** render single-node regions without balancer ([77760a7](https://github.com/wlix13/HexRift/commit/77760a72f2a14fa3cfd1cbc04b018a1a51026a0f))


### Documentation

* **topology:** document topology commands and nodes --json ([e09d665](https://github.com/wlix13/HexRift/commit/e09d665ec5f33027c19f55113dde7ed2dbf85b01))

## [0.12.1](https://github.com/wlix13/HexRift/compare/v0.12.0...v0.12.1) (2026-08-28)


### Features

* **derive:** derive hysteria certs by key type with deterministic ecdsa-p256 ([9b73382](https://github.com/wlix13/HexRift/commit/9b73382045acc45b20b61a74cec8d5dbc4d7360e))
* **links:** disable chrome parrot on hub-exit dials to ed25519 exits ([964125e](https://github.com/wlix13/HexRift/commit/964125ecabffe708490c0c9702de33a2d71d91f1))
* **schema:** add hysteria key_type ([da7e668](https://github.com/wlix13/HexRift/commit/da7e668e4abffb3b58d5e456c23a8b948999ac5f))


### Documentation

* **hysteria:** document key_type and chrome parrot behaviour ([864d5c8](https://github.com/wlix13/HexRift/commit/864d5c81699e098d2a0be319ba3fbdbd25ac8b94))

## [0.12.0](https://github.com/wlix13/HexRift/compare/v0.11.2...v0.12.0) (2026-08-27)


### ⚠ BREAKING CHANGES

* **links:** make hub-exit link protocol pluggable with vless and hysteria
* **inbounds:** add hysteria inbound spec and url builder
* **schema:** add hysteria config, exit protocol and overlay resolvers

### Features

* **derive:** add share --hy2 and hysteria topology badges ([d933ea9](https://github.com/wlix13/HexRift/commit/d933ea93430364147538d9ef09c9766333a7f65c))
* **derive:** make auto-derivation of hysteria certs, obfs password and endpoints ([7aa6cdb](https://github.com/wlix13/HexRift/commit/7aa6cdb1ac55d74a832ef74111956e2fb39cdfa8))
* **inbounds:** add hysteria inbound spec and url builder ([a4fb454](https://github.com/wlix13/HexRift/commit/a4fb4540fabd7d35fd6b901cc3ae8fe29ce48faa))
* **links:** make hub-exit link protocol pluggable with vless and hysteria ([4091977](https://github.com/wlix13/HexRift/commit/40919776ba4853b7461fd13c95126e36c3e4c66c))
* **schema:** add hysteria config, exit protocol and overlay resolvers ([cf21fb9](https://github.com/wlix13/HexRift/commit/cf21fb91988922e2a880776af99d055293a4cca8))


### Bug Fixes

* **app:** update deprecated click markup settings ([6aab243](https://github.com/wlix13/HexRift/commit/6aab243999b07193246216a732260894f67d1495))


### Documentation

* **hysteria:** document hysteria links, config knobs and derivation ([351162a](https://github.com/wlix13/HexRift/commit/351162a78d5264f4ba0317367bb6c9b99f7d3c19))

## [0.11.2](https://github.com/wlix13/HexRift/compare/v0.11.1...v0.11.2) (2026-08-08)


### Features

* **portals:** add support for publishing hub ports into reverse tunnel ([2181d98](https://github.com/wlix13/HexRift/commit/2181d98799eff3eef5df80cc1367e4fdc8e1efd9))
* **portals:** confine portal egress to declared matchers ([23e6339](https://github.com/wlix13/HexRift/commit/23e6339b7880dc55469d527b25ccc7b62246d1c8))


### Documentation

* **portals:** document published ports feature ([5d04818](https://github.com/wlix13/HexRift/commit/5d0481827a5c81c0486d09e224b9666dc9add83f))

## [0.11.1](https://github.com/wlix13/HexRift/compare/v0.11.0...v0.11.1) (2026-08-01)


### Bug Fixes

* **portals:** allow default final rule egress from reverse tunnel on portal ([a74d9ba](https://github.com/wlix13/HexRift/commit/a74d9ba24a7487706871fcd8ce3ffe6207feec0f))
* **portals:** stop deriving portal `sockopt` dial from hub IPv6 ([734fc16](https://github.com/wlix13/HexRift/commit/734fc16a8130b0afee19076832c29a6c3e5149e9))

## [0.11.0](https://github.com/wlix13/HexRift/compare/v0.10.2...v0.11.0) (2026-08-01)


### ⚠ BREAKING CHANGES

* **portals:** `users[].portals` no longer exists. Move each portal to top-level `portals:` section and list allowed users in `portals[].users`.

### Features

* **portals:** move portals to top-level section ([8a9ad92](https://github.com/wlix13/HexRift/commit/8a9ad926f71814af88395457cdb0b4e529ef99d4))


### Bug Fixes

* **schema:** reject portal members without routable identity ([a5f209e](https://github.com/wlix13/HexRift/commit/a5f209efcd0414ea878179f668955086fd28abc1))
* **schema:** reject uuid overrides that shadow another identity ([920c244](https://github.com/wlix13/HexRift/commit/920c244b9ca512e927a1375ffdfa2cadab1420b6))


### Documentation

* add explanations for trust levels and destructive operations ([8f0491d](https://github.com/wlix13/HexRift/commit/8f0491d49c9e443323d7436e6f8d2367a772c9b2))
* **portals:** add documentation about top-level portals ([2b8d920](https://github.com/wlix13/HexRift/commit/2b8d9201ed6ef8b60f4cedc3eaf263421c48248d))

## [0.10.2](https://github.com/wlix13/HexRift/compare/v0.10.1...v0.10.2) (2026-07-18)


### Features

* **observability:** opt-in Xray stats API and logging control ([9889c6d](https://github.com/wlix13/HexRift/commit/9889c6d27123fa73f5a940030376e719400df18c))

## [0.10.1](https://github.com/wlix13/HexRift/compare/v0.10.0...v0.10.1) (2026-07-15)


### Bug Fixes

* **xray:** replace hardcoded DNS rules with dynamic generation ([c7e70a1](https://github.com/wlix13/HexRift/commit/c7e70a1fc189f2cf0025c04726c8fe31e361e055))

## [0.10.0](https://github.com/wlix13/HexRift/compare/v0.9.1...v0.10.0) (2026-06-23)


### ⚠ BREAKING CHANGES

* **xray:** routeOnly is now set dynamically based on region type

### Features

* **xray:** replace SNIFFING with dynamic configuration based on region type ([4bb4f95](https://github.com/wlix13/HexRift/commit/4bb4f952fb48c7be83be76760bbf1d330d05c4d3))

## [0.9.1](https://github.com/wlix13/HexRift/compare/v0.9.0...v0.9.1) (2026-06-18)


### Features

* **haproxy:** add support for HAProxy-less topology ([8f43102](https://github.com/wlix13/HexRift/commit/8f431025747841277301cb3b117b3241792b1d05))


### Bug Fixes

* **xray_defaults:** set trusted_headers always ([69dec25](https://github.com/wlix13/HexRift/commit/69dec25566c8ecfa2548f3d00c3534caec0c8f0b))


### Documentation

* **README:** add paragraph about  HAProxy-less and all-in-one node topologies ([c4534b3](https://github.com/wlix13/HexRift/commit/c4534b36c0d627ee1998532684612caf5c34f085))

## [0.9.0](https://github.com/wlix13/HexRift/compare/v0.8.0...v0.9.0) (2026-06-14)


### ⚠ BREAKING CHANGES

* **render:** rename command `portal-gen` to `gen-portal`
* topology.yaml no longer accepts `mtproto`; configs that set it will fail schema validation. Remove all mtproto keys before upgrading.

### Features

* **constants:** add new constants and patterns; refactor schema models ([012d85a](https://github.com/wlix13/HexRift/commit/012d85a1fc2ad9f5520a8d54f9a1536f05983795))
* **docs:** add documentation for WireGuard and XDNS support ([8c30615](https://github.com/wlix13/HexRift/commit/8c30615afdff2de6204e5fba4f16fc22a810ae13))
* **inbounds:** introduce inbound spec base, registry, and modules ([a8a65b6](https://github.com/wlix13/HexRift/commit/a8a65b6f3c846db8d88792cfe21eb8d440b580d4))


### Documentation

* **readme:** add Codecov coverage badge ([cee2e46](https://github.com/wlix13/HexRift/commit/cee2e4617271cf05d09c552997104de48653ef3a))


### Code Refactoring

* remove mtproto support ([d91ab0b](https://github.com/wlix13/HexRift/commit/d91ab0b6249d3884b0623ef32bb9e5d266dc7118))
* **render:** consolidate render pipeline and drop context module ([baf32ed](https://github.com/wlix13/HexRift/commit/baf32ed41d533658af0497faee1e1d6a6251259d))
