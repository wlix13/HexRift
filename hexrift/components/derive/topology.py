"""Topology resolution: tags, published ports, balancers, routing rules."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from dataclasses import dataclass

from hexrift.components.derive.identity import Namespace
from hexrift.components.schema.models.regions import ExitNode, ExitRegion, HubNode, LeastLoadSettings
from hexrift.components.schema.models.root import ConglomerateConfig
from hexrift.components.schema.models.routing import HubRoute
from hexrift.constants import (
    SPECIAL_DESTINATIONS,
    ExitTransport,
    LbRole,
    LbStrategy,
    PublishNetwork,
    SpecialDestination,
    TagPrefix,
    TagSuffix,
)
from hexrift.errors import DeriveError
from hexrift.shared.xray_defaults import make_dns_direct_rule


def _node_tag(node: ExitNode, *, warp: bool = False) -> str:
    return f"{node_tag_prefix(node, warp=warp)}{node.id}"


def _primary_node(region: ExitRegion) -> ExitNode:
    if not region.nodes:
        raise DeriveError(f"Region {region.id!r} has no nodes")
    return next((n for n in region.nodes if n.lb_role != LbRole.BACKUP), region.nodes[0])


def _balanced(region: ExitRegion) -> bool:
    return region.lb_strategy is not None and len(region.nodes) > 1


def _region_target(region: ExitRegion, *, warp: bool = False) -> dict[str, str]:
    if _balanced(region):
        prefix = TagPrefix.LB_WARP if warp else TagPrefix.LB
        return {"balancerTag": f"{prefix}{region.id}"}
    return {"outboundTag": _node_tag(_primary_node(region), warp=warp)}


def _destination_target(
    dest: str,
    regions: Mapping[str, ExitRegion],
    nodes: Mapping[str, ExitNode],
) -> dict[str, str]:
    if dest in SPECIAL_DESTINATIONS:
        return {"outboundTag": dest}
    if dest in regions:
        return _region_target(regions[dest])
    if dest in nodes:
        return {"outboundTag": _node_tag(nodes[dest])}
    raise DeriveError(f"Unknown routing destination: {dest!r}")


def _resolve_fallback_tag(region: ExitRegion) -> str:
    if not region.nodes:
        raise DeriveError(f"Region {region.id!r} has no nodes")
    if region.lb_fallback is None:
        return _node_tag(_primary_node(region))
    fb_node = next((n for n in region.nodes if n.id == region.lb_fallback), None)
    return _node_tag(fb_node) if fb_node is not None else region.lb_fallback


def _build_strategy(region: ExitRegion) -> dict:
    """Build strategy for balancer with leastLoad settings when applicable."""

    strategy: dict = {"type": region.lb_strategy}
    if region.lb_strategy == LbStrategy.LEAST_LOAD:
        settings = region.lb_least_load or LeastLoadSettings()
        strategy["settings"] = settings.xray_settings
    return strategy


def _route_user_filter(route: HubRoute, ns: Namespace) -> dict:
    emails = [
        *(ns.user_email(u) for u in route.users or ()),
        *(route.proxy_users or ()),
    ]
    return {"user": emails} if emails else {}


def _iter_publish_rules(published: list[PublishedPort]) -> Iterator[dict]:
    for pub in published:
        if pub.allow:
            yield {
                "inboundTag": [pub.tag],
                "source": pub.allow,
                "outboundTag": pub.reverse_tag,
            }
            # Deny anything allowlist did not match, without it port is open
            yield {
                "inboundTag": [pub.tag],
                "outboundTag": SpecialDestination.BLOCKED,
            }
        else:
            yield {
                "inboundTag": [pub.tag],
                "outboundTag": pub.reverse_tag,
            }


def _iter_route_rules(
    route: HubRoute,
    ns: Namespace,
    target: Mapping[str, str],
    *,
    include_ips: bool = True,
) -> Iterator[dict]:
    """Yield domain, ip, or bare-user-filter rules for one hub route."""

    user_filter = _route_user_filter(route, ns)
    if route.domains:
        yield {
            "domain": route.domains,
            **user_filter,
            **target,
        }
    if include_ips and route.ips:
        yield {
            "ip": route.ips,
            **user_filter,
            **target,
        }
    if not route.domains and not route.ips and user_filter:
        yield {
            **user_filter,
            **target,
        }


def _iter_portal_rules(config: ConglomerateConfig, ns: Namespace) -> Iterator[dict]:
    for portal in config.portals:
        user_filter = {"user": [ns.user_email(u) for u in portal.users]}
        tag = portal_tag(portal.id)
        if portal.routes.domains:
            yield {
                "domain": portal.routes.domains,
                **user_filter,
                "outboundTag": tag,
            }
        if portal.routes.ips:
            yield {
                "ip": portal.routes.ips,
                **user_filter,
                "outboundTag": tag,
            }


def _iter_region_balancers(region: ExitRegion) -> Iterator[dict]:
    fb_tag = _resolve_fallback_tag(region)
    strategy = _build_strategy(region)
    yield {
        "tag": f"{TagPrefix.LB}{region.id}",
        "selector": [region.id],
        "fallbackTag": fb_tag,
        "strategy": strategy,
    }
    if region.warp is not None:
        yield {
            "tag": f"{TagPrefix.LB_WARP}{region.id}",
            "selector": [f"{TagPrefix.WARP}{region.id}"],
            "fallbackTag": f"{TagPrefix.WARP}{fb_tag}",
            "strategy": strategy,
        }


def _iter_hub_routing_rules(config: ConglomerateConfig, published: list[PublishedPort]) -> Iterator[dict]:
    ns = Namespace(config.global_.namespace)
    routing = config.routing
    exit_regions = rendered_exit_regions(config)
    regions = {r.id: r for r in config.exit_regions}
    nodes = {n.id: n for r in config.exit_regions for n in r.nodes}

    blocked_routes = [r for r in routing.hub_routes if r.destination == SpecialDestination.BLOCKED]
    direct_routes = [r for r in routing.hub_routes if r.destination == SpecialDestination.DIRECT]
    routed = [
        r for r in routing.hub_routes if r.destination not in (SpecialDestination.BLOCKED, SpecialDestination.DIRECT)
    ]

    # 0. Published ports ahead of every other rule so none can re-steer them
    yield from _iter_publish_rules(published)

    # 1. DNS localhost
    yield make_dns_direct_rule(
        config.global_.dns.address,
        config.global_.dns.port,
    )

    # 2. vlessRoute per exit region
    for region in exit_regions:
        yield {
            "vlessRoute": str(region.vless_route),
            **_region_target(region),
        }

    # 3. vlessRoute per warp-enabled exit region
    for region in exit_regions:
        if region.warp is not None:
            yield {
                "vlessRoute": str(region.warp.vless_route),
                **_region_target(region, warp=True),
            }

    # 4. Blocked domain and bare-user rules
    blocked_target = {"outboundTag": SpecialDestination.BLOCKED}
    for route in blocked_routes:
        yield from _iter_route_rules(route, ns, blocked_target, include_ips=False)

    # 5 & 6. Portal domain and IP routes
    yield from _iter_portal_rules(config, ns)

    # 7. hub_routes to warp, exit regions, and exit nodes
    for route in routed:
        target = _destination_target(route.destination, regions, nodes)
        yield from _iter_route_rules(route, ns, target)

    # 8 & 9. Direct domain and IP routes
    direct_target = {"outboundTag": SpecialDestination.DIRECT}
    for route in direct_routes:
        yield from _iter_route_rules(route, ns, direct_target)

    # 10. Blocked IP rules
    for route in blocked_routes:
        if route.ips:
            yield {
                "ip": route.ips,
                **_route_user_filter(route, ns),
                **blocked_target,
            }

    # 11. Default fallthrough
    yield {
        "network": "TCP,UDP",
        **_destination_target(routing.hub_default, regions, nodes),
    }


def node_tag_prefix(node: ExitNode, *, warp: bool = False) -> str:
    """Outbound tag prefix for exit node."""

    backup = TagPrefix.BACKUP if node.lb_role == LbRole.BACKUP else TagPrefix.NONE
    return f"{TagPrefix.WARP}{backup}" if warp else str(backup)


def portal_tag(portal_id: str) -> str:
    """Get outbound tag for portal."""

    return f"{portal_id}{TagSuffix.PORTAL}"


def publish_tag(portal_id: str, port: int) -> str:
    return f"{portal_id}{TagSuffix.PUBLISH}-{port}"


def direct_tag(transport: ExitTransport) -> str:
    """Inbound tag of direct VLESS listener, names transport."""

    return f"direct-{transport.value}"


@dataclass(frozen=True)
class PublishedPort:
    """One portal published port resolved by single hub node."""

    tag: str
    reverse_tag: str
    port: int
    target_host: str
    target_port: int
    network: PublishNetwork
    allow: list[str]


def resolve_node_publishes(config: ConglomerateConfig, node: HubNode) -> list[PublishedPort]:
    """Published ports resolved by single hub node, in portal then declaration order."""

    resolved: list[PublishedPort] = []
    for portal in config.portals:
        reverse_tag = portal_tag(portal.id)
        for entry in portal.publish:
            if entry.nodes is not None and node.id not in entry.nodes:
                continue
            target_host, target_port = entry.target_host_port
            resolved.append(
                PublishedPort(
                    tag=publish_tag(portal.id, entry.port),
                    reverse_tag=reverse_tag,
                    port=entry.port,
                    target_host=target_host,
                    target_port=target_port,
                    network=entry.network,
                    allow=list(entry.allow) if entry.allow else [],
                )
            )
    return resolved


def rendered_exit_regions(config: ConglomerateConfig) -> list[ExitRegion]:
    return [r for r in config.exit_regions if r.nodes]


def build_balancers(exit_regions: list[ExitRegion]) -> list[dict]:
    """Build lb-{region} balancers (and lb-warp-{region} for warp-enabled regions) with lb_strategy."""

    return [b for region in exit_regions if _balanced(region) for b in _iter_region_balancers(region)]


def build_hub_routing_rules(config: ConglomerateConfig, published: list[PublishedPort]) -> list[dict]:
    """Build ordered routing rule list for hub node."""

    return list(_iter_hub_routing_rules(config, published))


def build_burst_observatory_selectors(exit_regions: list[ExitRegion]) -> list[str]:
    """Selectors for burstObservatory: all regions with LB + warp variants for warp-enabled."""

    selectors: list[str] = []
    for region in exit_regions:
        if _balanced(region):
            selectors.append(region.id)
            if region.warp is not None:
                selectors.append(f"{TagPrefix.WARP}{region.id}")
    return selectors
