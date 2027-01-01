from types import SimpleNamespace
from typing import cast
from uuid import UUID

from hexrift.components.derive.identity import Namespace
from hexrift.components.keys.store import NodeKeys
from hexrift.components.schema.models.defaults import DefaultsConfig
from hexrift.components.schema.models.regions import (
    CertificateFiles,
    ExitNode,
    ExitRegion,
    HubNode,
    HubRegion,
    TlsConfig,
    TlsOverride,
)
from hexrift.components.schema.models.resolve import resolve_node_xhttp, resolve_region_tls
from hexrift.components.schema.models.root import ConglomerateConfig
from hexrift.components.schema.models.shared import RealityConfig, XhttpConfig, XhttpOverride
from hexrift.constants import RegionType
from hexrift.inbounds.base import InboundEnv, ShareClient
from hexrift.inbounds.xhttp import XHTTP_SPEC, TlsXhttpContext, get_hub_user_short_ids, get_hub_vless_clients
from hexrift.shared.xhttp import XHTTP_EXTRA, XMUX, make_xhttp_settings
from hexrift.shared.xray_defaults import make_inbound_sockopt
from tests.unit.inbounds.helpers import make_defaults, make_hub_region, make_portal, make_user, split_xhttp_share_url
from tests.unit.render.helpers import make_shared


class TestGetHubVlessClients:
    def test_portal_client_has_reverse_field(self):
        ns = Namespace("t.ns")
        u = make_user("alice", access=["xhttp"])
        p = make_portal("home", users=["alice"], domains=["home.example.com"])
        clients = get_hub_vless_clients([u], [p], ns)
        portal_client = next((c for c in clients if c["email"] == "home@portal.t.ns"), None)
        assert portal_client is not None
        assert portal_client.get("reverse") == {"tag": "home-portal"}

    def test_one_client_per_portal(self):
        ns = Namespace("t.ns")
        u = make_user("alice", access=["xhttp"])
        portals = [
            make_portal("home", users=["alice"], domains=["home.example.com"]),
            make_portal("k2", users=["alice"], domains=["k2.example.com"]),
        ]
        clients = get_hub_vless_clients([u], portals, ns)
        emails = [c["email"] for c in clients]
        assert "home@portal.t.ns" in emails
        assert "k2@portal.t.ns" in emails

    def test_portal_client_present_without_member_access(self):
        # Portal clients are portal-owned; member users' access types are irrelevant.
        ns = Namespace("t.ns")
        u = make_user("alice", access=["wireguard"])
        p = make_portal("home", users=["alice"], domains=["home.example.com"])
        clients = get_hub_vless_clients([u], [p], ns)
        assert any(c["email"] == "home@portal.t.ns" for c in clients)

    def test_shared_portal_emits_single_client(self):
        ns = Namespace("t.ns")
        users = [make_user("alice"), make_user("bob")]
        p = make_portal("home", users=["alice", "bob"], domains=["home.example.com"])
        clients = get_hub_vless_clients(users, [p], ns)
        portal_clients = [c for c in clients if c["email"] == "home@portal.t.ns"]
        assert len(portal_clients) == 1

    def test_portal_client_reverse_tag_matches_id(self):
        ns = Namespace("t.ns")
        u = make_user("alice", access=["xhttp"])
        p = make_portal("k2", users=["alice"], domains=["k2.example.com"])
        clients = get_hub_vless_clients([u], [p], ns)
        k2_client = next(c for c in clients if c["email"] == "k2@portal.t.ns")
        assert k2_client["reverse"] == {"tag": "k2-portal"}

    def test_portal_client_uuid_is_portal_scoped(self):
        ns = Namespace("t.ns")
        u = make_user("alice", access=["xhttp"])
        p = make_portal("home", users=["alice"], domains=["home.example.com"])
        clients = get_hub_vless_clients([u], [p], ns)
        portal_client = next(c for c in clients if c["email"] == "home@portal.t.ns")
        assert portal_client["id"] == str(ns.portal_uuid("home"))
        assert portal_client["id"] != str(ns.user_uuid("alice"))

    def test_non_portal_clients_have_no_reverse_field(self):
        ns = Namespace("t.ns")
        u = make_user("alice", access=["xhttp", "server"])
        clients = get_hub_vless_clients([u], [], ns)
        assert clients
        for c in clients:
            assert "reverse" not in c


class TestGetHubUserShortIds:
    def test_user_without_guests_skipped(self):
        ns = Namespace("t.ns")
        u = make_user("alice", access=["xhttp"], guests=[])
        result = get_hub_user_short_ids([u], ns)
        assert result == []

    def test_user_with_guests_included(self):
        ns = Namespace("t.ns")
        u = make_user("bob", access=["xhttp"], guests=["laptop", "phone"])
        result = get_hub_user_short_ids([u], ns)
        assert len(result) == 1  # one short_id per user

    def test_dedup_same_user(self):
        ns = Namespace("t.ns")
        u = make_user("bob", access=["xhttp", "cdn"], guests=["laptop"])
        result = get_hub_user_short_ids([u], ns)
        assert len(result) == 1

    def test_no_xhttp_and_no_cdn_skipped(self):
        ns = Namespace("t.ns")
        u = make_user("alice", access=["proxy"], guests=["laptop"])
        result = get_hub_user_short_ids([u], ns)
        assert result == []


_CERT = CertificateFiles(cert_file="/c.pem", key_file="/k.pem")
_KEYS = NodeKeys(
    reality_private_key="p",
    reality_public_key="p",
    decryption="mlkem768x25519plus.native.600s.PRIV",
    encryption="mlkem768x25519plus.native.0rtt.PUB",
)
_NONE_KEYS = NodeKeys(
    reality_private_key="p",
    reality_public_key="p",
    decryption="none",
    encryption="none",
)


def _hub_env(
    region: HubRegion,
    defaults: DefaultsConfig,
    users: list | None = None,
    portals: list | None = None,
    keys: NodeKeys = _KEYS,
) -> InboundEnv:
    cfg = cast(
        ConglomerateConfig,
        SimpleNamespace(
            defaults=defaults,
            users=users if users is not None else [make_user("alice")],
            portals=portals or [],
            groups=[],
            global_=SimpleNamespace(namespace="t.ns"),
        ),
    )
    return InboundEnv(config=cfg, region=region, node=region.nodes[0], node_keys=keys)


class TestResolveRegionTls:
    def test_default_tls_applies_unless_region_picks_reality(self):
        defaults = make_defaults(tls=TlsConfig(certificate=_CERT))
        assert resolve_region_tls(make_hub_region(), defaults) == TlsConfig(certificate=_CERT)
        reality = make_hub_region(reality=RealityConfig(dest="a.com:443"))
        assert resolve_region_tls(reality, defaults) is None

    def test_region_certificate_replaces_default(self):
        other = CertificateFiles(cert_file="/c2.pem", key_file="/k2.pem")
        defaults = make_defaults(tls=TlsConfig(certificate=_CERT))
        region = make_hub_region(tls=TlsOverride(certificate=other))
        assert resolve_region_tls(region, defaults) == TlsConfig(certificate=other)

    def test_region_tls_under_reality_default_needs_only_certificate(self):
        region = make_hub_region(tls=TlsOverride(certificate=_CERT))
        assert resolve_region_tls(region, make_defaults()) == TlsConfig(certificate=_CERT)


class TestResolveNodeXhttp:
    def test_hub_layers_node_over_region_over_defaults(self):
        defaults = make_defaults(xhttp=XhttpConfig(path="/d/"))
        region = make_hub_region()
        assert resolve_node_xhttp(region.nodes[0], region, defaults) == XhttpConfig(path="/d/")
        region = make_hub_region(xhttp=XhttpOverride(path="/r/"))
        assert resolve_node_xhttp(region.nodes[0], region, defaults) == XhttpConfig(path="/r/")
        node = HubNode(id="n", hostname="h.t.ns", xhttp=XhttpOverride(path="/n/"))
        region = make_hub_region(nodes=[node], xhttp=XhttpOverride(path="/r/"))
        assert resolve_node_xhttp(node, region, defaults) == XhttpConfig(path="/n/")

    def test_partial_block_keeps_what_it_does_not_set(self):
        defaults = make_defaults(xhttp=XhttpConfig(path="/d/"))
        node = HubNode(id="n", hostname="h.t.ns", xhttp=XhttpOverride(host="cdn.a.com"))
        region = make_hub_region(nodes=[node])
        assert resolve_node_xhttp(node, region, defaults) == XhttpConfig(path="/d/", host="cdn.a.com")

    def test_exit_layers_region_over_defaults(self):
        defaults = make_defaults(exit_xhttp=XhttpConfig(path="/d/", host="cdn.a.com"))
        node = ExitNode(id="e", hostname="e.t.ns", reality=RealityConfig(dest="a.com:443"))
        region = ExitRegion(id="x", type=RegionType.EXIT, vless_route=1, nodes=[node], xhttp=XhttpOverride(path="/r/"))
        assert resolve_node_xhttp(node, region, defaults) == XhttpConfig(path="/r/", host="cdn.a.com")

    def test_default_host_skips_region_serving_other_security(self):
        defaults = make_defaults(xhttp=XhttpConfig(path="/d/", host="www.microsoft.com"))
        region = make_hub_region(tls=TlsOverride(certificate=_CERT))
        assert resolve_node_xhttp(region.nodes[0], region, defaults) == XhttpConfig(path="/d/")


class TestXhttpSpecTls:
    def test_hub_serves_operator_cert_to_tls_users_and_portals(self):
        region = make_hub_region(tls=TlsOverride(certificate=_CERT), xhttp=XhttpOverride(path="/t/"))
        users = [make_user("alice", access=["tls", "server"], guests=["laptop"]), make_user("bob", access=["xhttp"])]
        portals = [make_portal("home", users=["bob"], domains=["home.example.com"])]
        ctx = XHTTP_SPEC.build_context(_hub_env(region, make_defaults(), users=users, portals=portals))
        assert isinstance(ctx, TlsXhttpContext)
        assert (ctx.xhttp_host, ctx.xhttp_path, ctx.certificate) == ("h.test.ns", "/t/", _CERT)
        assert [c["email"] for c in ctx.clients] == [
            "alice@t.ns",
            "alice-server@alice",
            "laptop@alice",
            "home@portal.t.ns",
        ]
        shared = make_shared(haproxy=False, ipv6=True)
        frag = XHTTP_SPEC.fragment(ctx, shared)
        assert (frag["tag"], frag["listen"], frag["port"]) == ("direct-xhttp", "::", 443)
        assert frag["streamSettings"] == {
            "network": "xhttp",
            "security": "tls",
            "xhttpSettings": make_xhttp_settings("h.test.ns", "/t/"),
            "tlsSettings": {
                "alpn": ["h2", "http/1.1"],
                "certificates": [{"certificateFile": "/c.pem", "keyFile": "/k.pem"}],
            },
            "sockopt": make_inbound_sockopt(True, shared.trusted_forwarded_headers),
        }


class TestXhttpShareUrl:
    _CLIENT = ShareClient(UUID(int=1), "0123456789abcdef", "chrome", "hub1-alice")

    def test_reality(self):
        env = _hub_env(make_hub_region(), make_defaults())
        url = XHTTP_SPEC.share_url(XHTTP_SPEC.build_context(env), env, self._CLIENT)
        assert split_xhttp_share_url(url) == (
            "vless://00000000-0000-0000-0000-000000000001@h.test.ns:443"
            "?encryption=mlkem768x25519plus.native.0rtt.PUB&flow=xtls-rprx-vision-udp443&security=reality&sni=vk.com&fp=chrome&pbk=p&sid=0123456789abcdef"
            "&type=xhttp&host=vk.com&path=%2Fhub%2F&mode=auto",
            {**XHTTP_EXTRA, "xmux": XMUX},
            "hub1-alice",
        )

    def test_tls_host_override_leaves_sni_on_the_node_hostname(self):
        region = make_hub_region(tls=TlsOverride(certificate=_CERT), xhttp=XhttpOverride(path="/t/", host="cdn.a.com"))
        env = _hub_env(region, make_defaults())
        url = XHTTP_SPEC.share_url(XHTTP_SPEC.build_context(env), env, self._CLIENT)
        assert split_xhttp_share_url(url) == (
            "vless://00000000-0000-0000-0000-000000000001@h.test.ns:443"
            "?encryption=mlkem768x25519plus.native.0rtt.PUB&flow=xtls-rprx-vision-udp443&security=tls&sni=h.test.ns&fp=chrome&alpn=h2%2Chttp%2F1.1"
            "&type=xhttp&host=cdn.a.com&path=%2Ft%2F&mode=auto",
            {**XHTTP_EXTRA, "xmux": XMUX},
            "hub1-alice",
        )

    def test_tls(self):
        region = make_hub_region(tls=TlsOverride(certificate=_CERT), xhttp=XhttpOverride(path="/t/"))
        env = _hub_env(region, make_defaults())
        url = XHTTP_SPEC.share_url(XHTTP_SPEC.build_context(env), env, self._CLIENT)
        assert split_xhttp_share_url(url) == (
            "vless://00000000-0000-0000-0000-000000000001@h.test.ns:443"
            "?encryption=mlkem768x25519plus.native.0rtt.PUB&flow=xtls-rprx-vision-udp443&security=tls&sni=h.test.ns&fp=chrome&alpn=h2%2Chttp%2F1.1"
            "&type=xhttp&host=h.test.ns&path=%2Ft%2F&mode=auto",
            {**XHTTP_EXTRA, "xmux": XMUX},
            "hub1-alice",
        )

    def test_hub_without_vless_encryption_drops_the_flow(self):
        env = _hub_env(make_hub_region(), make_defaults(), keys=_NONE_KEYS)
        ctx = XHTTP_SPEC.build_context(env)
        url = XHTTP_SPEC.share_url(ctx, env, self._CLIENT)

        assert [client["flow"] for client in ctx.clients] == [""]
        assert split_xhttp_share_url(url) == (
            "vless://00000000-0000-0000-0000-000000000001@h.test.ns:443"
            "?encryption=none&flow=&security=reality&sni=vk.com&fp=chrome&pbk=p&sid=0123456789abcdef"
            "&type=xhttp&host=vk.com&path=%2Fhub%2F&mode=auto",
            {**XHTTP_EXTRA, "xmux": XMUX},
            "hub1-alice",
        )
