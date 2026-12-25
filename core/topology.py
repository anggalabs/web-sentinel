"""Attack-surface topology graph builder (pure stdlib, read-only).

Turns the module results + aggregated findings a scan already produced into a
deterministic ``{nodes, edges, summary}`` graph for the Web Dashboard. This
module never probes anything: it only visualises existing audit data, with
safe fallbacks when a module/field is absent (older reports included).

Node types: ``target``, ``host``, ``ip``, ``service``, ``endpoint``,
``finding`` and ``group`` (a "+N more" rollup used when the node cap bites).
Severity rolls up finding -> endpoint/service -> host -> target so a node's
colour always reflects the worst finding attached to it or its children.
"""

import re
from urllib.parse import urlparse

SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
_SEV_RANK = {name: idx for idx, name in enumerate(SEVERITIES)}
_SEV_RANK["SECURE"] = len(SEVERITIES)
RISKY_PORTS = {21, 23, 445, 1433, 1521, 3306, 3389, 5432, 6379, 9200, 27017}
_TYPE_PRIORITY = {"target": 0, "host": 1, "ip": 2, "service": 3, "endpoint": 4, "finding": 5, "group": 6}
_IP_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
_HOST_RE = re.compile(r"^[A-Za-z0-9.\-_]+(?::\d+)?$")
_MAX_LABEL = 140
_MAX_FINDINGS_PER_NODE = 20


def _clean(value, limit=_MAX_LABEL):
    text = str(value or "").strip()
    return text[:limit]


def _norm_severity(value):
    sev = str(value or "INFO").strip().upper()
    return sev if sev in _SEV_RANK else "INFO"


def _worse(a, b):
    return a if _SEV_RANK.get(a, 99) <= _SEV_RANK.get(b, 99) else b


def _split_host_port(host):
    host = _clean(host).strip("[]").lower()
    if host.count(":") == 1:
        name, _, port = host.partition(":")
        if port.isdigit():
            return name, int(port)
    return host, None


def _parse_location(value):
    """Return (host, port, path) for a URL/host/path string; any part may be ''."""
    text = _clean(value, 500)
    if not text or text == "-":
        return "", None, ""
    if "://" in text:
        try:
            parsed = urlparse(text)
        except ValueError:
            return "", None, ""
        return (parsed.hostname or "").lower(), parsed.port, parsed.path or "/"
    if text.startswith("/"):
        return "", None, text.split("?", 1)[0]
    # Bare host, host/path, or an API operation such as "GET /api/users".
    op = re.match(r"^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\s+(\S+)$", text, re.I)
    if op:
        return _parse_location(op.group(1))
    head, _, rest = text.partition("/")
    if _HOST_RE.match(head) and ("." in head or _IP_RE.match(head.split(":")[0])):
        host, port = _split_host_port(head)
        return host, port, ("/" + rest.split("?", 1)[0]) if rest else ""
    return "", None, ""


def _is_ip(host):
    return bool(_IP_RE.match(host or ""))


class _Graph:
    def __init__(self, target):
        self.nodes = {}
        self.edges = set()
        host, port, _ = _parse_location(target)
        label = host or _clean(target) or "target"
        if port:
            label = "%s:%d" % (label, port)
        self.target_host = host
        self.target_id = self.add("target", label, detail={"target": _clean(target, 500)})

    def add(self, ntype, label, severity="SECURE", detail=None):
        label = _clean(label) or ntype
        node_id = "%s:%s" % (ntype, label.lower())
        node = self.nodes.get(node_id)
        if node is None:
            node = {
                "id": node_id, "type": ntype, "label": label,
                "severity": _norm_severity(severity), "finding_count": 0,
                "findings": [], "detail": {},
            }
            self.nodes[node_id] = node
        node["severity"] = _worse(node["severity"], _norm_severity(severity))
        for key, val in (detail or {}).items():
            if val not in (None, "", [], {}) and key not in node["detail"]:
                node["detail"][key] = val if not isinstance(val, str) else _clean(val, 300)
        return node_id

    def link(self, source, dest, relation):
        if source and dest and source != dest and source in self.nodes and dest in self.nodes:
            self.edges.add((source, dest, relation))

    def host_node(self, host, detail=None):
        host, _port = _split_host_port(host)
        if not host:
            return self.target_id
        if host == self.target_host:
            return self.target_id
        node_id = self.add("ip" if _is_ip(host) else "host", host, detail=detail)
        self.link(self.target_id, node_id, "subdomain" if not _is_ip(host) else "resolves_to")
        return node_id

    def ip_node(self, ip, parent_id=None):
        ip = _clean(ip).strip("[]")
        if not ip:
            return None
        node_id = self.add("ip", ip)
        self.link(parent_id or self.target_id, node_id, "resolves_to")
        return node_id

    def endpoint_node(self, value, kind="endpoint", detail=None):
        text = _clean(value, 500)
        if not text:
            return None
        host, port, path = _parse_location(text)
        if not path and not host:
            return None
        parent = self.host_node(host) if host else self.target_id
        label = path or "/"
        if host and host != self.target_host:
            label = host + label
        merged = {"kind": kind, "url": text}
        merged.update(detail or {})
        node_id = self.add("endpoint", label, detail=merged)
        self.link(parent, node_id, "exposes")
        return node_id


def _as_list(value):
    return value if isinstance(value, list) else []


def _module(modules, key):
    data = modules.get(key) if isinstance(modules, dict) else None
    return data if isinstance(data, dict) else {}


def _ingest_modules(graph, modules):
    sub = _module(modules, "Subdomain Enumeration")
    for item in _as_list(sub.get("subdomains")):
        if isinstance(item, dict):
            host = item.get("host") or item.get("subdomain") or item.get("name")
            node_id = graph.host_node(host) if host else None
            if node_id and item.get("ip"):
                graph.ip_node(item["ip"], node_id)
        else:
            match = re.match(r"^(.*?)\s*\((.*?)\)\s*$", str(item))
            host, ip = (match.group(1), match.group(2)) if match else (str(item), "")
            node_id = graph.host_node(host)
            if ip:
                graph.ip_node(ip.split(",")[0], node_id)
    for ip in _as_list(sub.get("wildcard_ips")):
        graph.ip_node(ip)

    prober = _module(modules, "Live Web Prober")
    for svc in _as_list(prober.get("live_services")):
        if not isinstance(svc, dict) or not svc.get("url"):
            continue
        host, port, _ = _parse_location(svc["url"])
        parent = graph.host_node(host) if host else graph.target_id
        scheme = str(svc["url"]).split("://", 1)[0] if "://" in str(svc["url"]) else "http"
        label = "%s://%s" % (scheme, host or graph.target_host or "target")
        if port:
            label += ":%d" % port
        priority = svc.get("priority_score") or 0
        severity = "HIGH" if priority >= 70 else "MEDIUM" if priority >= 40 else "SECURE"
        node_id = graph.add("service", label, severity, {
            "status": svc.get("status"), "title": svc.get("title"),
            "server": svc.get("server"), "priority_score": priority,
            "tags": ", ".join(str(t) for t in _as_list(svc.get("tags"))[:6]),
        })
        graph.link(parent, node_id, "serves")

    deep = _module(modules, "Subdomain Deep Scan")
    for host in _as_list(deep.get("hosts_scanned")):
        graph.host_node(str(host))

    ports_mod = _module(modules, "Port Scanner")
    ip_parent = graph.ip_node(ports_mod.get("target_ip")) or graph.target_id
    for item in _as_list(ports_mod.get("open_ports")):
        if isinstance(item, dict):
            port, service, banner = item.get("port"), item.get("service"), item.get("banner")
        else:
            match = re.match(r"^(\d+)/(.*?)\s*(?:\((.*)\))?$", str(item))
            if not match:
                continue
            port, service, banner = int(match.group(1)), match.group(2), match.group(3)
        if not port:
            continue
        severity = "MEDIUM" if int(port) in RISKY_PORTS else "SECURE"
        node_id = graph.add("service", "%s/%s" % (port, service or "tcp"), severity,
                             {"port": int(port), "banner": banner})
        graph.link(ip_parent, node_id, "listens_on")

    intel = _module(modules, "Threat Intelligence & CVE Hunter")
    intel_ip = graph.ip_node(intel.get("ip")) or graph.target_id
    for port in _as_list(intel.get("shodan_ports")):
        try:
            port = int(port)
        except (TypeError, ValueError):
            continue
        severity = "MEDIUM" if port in RISKY_PORTS else "SECURE"
        node_id = graph.add("service", "%d/tcp" % port, severity,
                             {"port": port, "source": "Shodan InternetDB"})
        graph.link(intel_ip, node_id, "listens_on")

    crawler = _module(modules, "Web Crawler")
    for url in _as_list(crawler.get("parameterized_endpoints")):
        graph.endpoint_node(url, "parameterized")
    for url in _as_list(crawler.get("endpoints")):
        graph.endpoint_node(url)
    for url in _as_list(crawler.get("websocket_endpoints")):
        graph.endpoint_node(url, "websocket")
    for url in _as_list(crawler.get("grpc_endpoints")):
        graph.endpoint_node(url, "grpc-web")

    fuzzer = _module(modules, "Directory Fuzzer")
    for entry in _as_list(fuzzer.get("entries")):
        if isinstance(entry, dict):
            graph.endpoint_node(entry.get("url") or entry.get("path"), "discovered_path",
                                {"status": entry.get("status")})
        else:
            match = re.match(r"^\[(\d+)\]\s+\S+\s+\((.*)\)$", str(entry))
            graph.endpoint_node(match.group(2) if match else entry, "discovered_path")

    api = _module(modules, "API Security Audit")
    for spec in _as_list(api.get("specs_found")):
        if isinstance(spec, dict):
            graph.endpoint_node(spec.get("url"), "openapi", {"title": spec.get("title")})
    for gql in _as_list(api.get("graphql_endpoints")):
        graph.endpoint_node(gql.get("url") if isinstance(gql, dict) else gql, "graphql")
    for url in _as_list(api.get("websocket_endpoints_audited")):
        graph.endpoint_node(url, "websocket")
    for op in _as_list(api.get("endpoints")):
        graph.endpoint_node(op, "api_operation")
    for hook in _as_list(api.get("webhooks")):
        if isinstance(hook, dict) and hook.get("name"):
            node_id = graph.add("endpoint", "webhook:" + _clean(hook["name"], 80),
                                 detail={"kind": "webhook", "method": hook.get("method")})
            graph.link(graph.target_id, node_id, "exposes")

    spa = _module(modules, "SPA Crawler")
    for url in _as_list(spa.get("endpoints")):
        graph.endpoint_node(url, "spa_route")

    tls = _module(modules, "TLS/SSL Audit")
    for san in _as_list(tls.get("sans")):
        name = str(san).lstrip("*.")
        if name and "." in name:
            graph.host_node(name)

    dns = _module(modules, "DNS & Email Security")
    for dangling in _as_list(dns.get("dangling_cnames")):
        if isinstance(dangling, dict) and dangling.get("subdomain"):
            node_id = graph.host_node(dangling["subdomain"],
                                      {"cname": dangling.get("cname"),
                                       "provider": dangling.get("provider")})
            graph.nodes[node_id]["severity"] = _worse(
                graph.nodes[node_id]["severity"], "HIGH" if dangling.get("verified") else "MEDIUM")


def _finding_parent(graph, finding):
    location = finding.get("location") or finding.get("url") or finding.get("path") or ""
    host, _port, path = _parse_location(location)
    if path and path != "/":
        label = path
        if host and host != graph.target_host:
            label = host + label
        candidate = "endpoint:%s" % label.lower()
        if candidate in graph.nodes:
            return candidate
        # A finding on an undiscovered path still deserves its endpoint node.
        created = graph.endpoint_node(location, "finding_location")
        if created:
            return created
    if host:
        return graph.host_node(host)
    if finding.get("host"):
        return graph.host_node(str(finding["host"]))
    return graph.target_id


def _ingest_findings(graph, modules, findings):
    items = [f for f in _as_list(findings) if isinstance(f, dict)]
    seen = {(str(f.get("title") or f.get("name") or "").lower(),
             str(f.get("location") or f.get("url") or "").lower()) for f in items}
    # Subdomain deep-scan findings are not part of the aggregated list.
    deep = _module(modules, "Subdomain Deep Scan")
    for raw in _as_list(deep.get("findings")):
        if not isinstance(raw, dict):
            continue
        entry = {
            "severity": raw.get("severity"), "module": "Subdomain Deep Scan",
            "title": raw.get("name") or raw.get("type") or "Finding",
            "location": raw.get("url") or raw.get("host") or "",
            "host": raw.get("host"),
        }
        key = (str(entry["title"]).lower(), str(entry["location"]).lower())
        if key not in seen:
            seen.add(key)
            items.append(entry)

    for finding in items:
        severity = _norm_severity(finding.get("severity"))
        title = _clean(finding.get("title") or finding.get("name") or finding.get("type") or "Finding")
        parent_id = _finding_parent(graph, finding)
        node_id = graph.add("finding", title, severity, {
            "module": finding.get("module"),
            "location": finding.get("location") or finding.get("url"),
            "confidence": finding.get("confidence"),
        })
        graph.link(parent_id, node_id, "has_finding")
        summary = {"title": title, "severity": severity,
                   "module": _clean(finding.get("module"), 80),
                   "location": _clean(finding.get("location") or finding.get("url"), 300)}
        for attach_id in (node_id, parent_id):
            node = graph.nodes[attach_id]
            node["finding_count"] += 1
            node["severity"] = _worse(node["severity"], severity)
            if len(node["findings"]) < _MAX_FINDINGS_PER_NODE:
                node["findings"].append(summary)
    return len(items)


def _rollup_severity(graph):
    parents = {}
    for source, dest, _rel in graph.edges:
        parents.setdefault(dest, []).append(source)
    # Propagate worst severity upward until stable (graph is a shallow DAG).
    for _ in range(8):
        changed = False
        for dest, sources in parents.items():
            sev = graph.nodes[dest]["severity"]
            for source in sources:
                node = graph.nodes[source]
                merged = _worse(node["severity"], sev)
                if merged != node["severity"]:
                    node["severity"] = merged
                    changed = True
        if not changed:
            break
    children = {}
    for source, dest, _rel in graph.edges:
        children.setdefault(source, []).append(dest)
    for node in graph.nodes.values():
        if node["type"] == "finding":
            continue
        seen, stack, reachable = set(), list(children.get(node["id"], [])), 0
        while stack:
            current = stack.pop()
            if current in seen or current not in graph.nodes:
                continue
            seen.add(current)
            if graph.nodes[current]["type"] == "finding":
                reachable += graph.nodes[current]["finding_count"]
            stack.extend(children.get(current, []))
        node["finding_count"] = max(node["finding_count"], reachable)


def _prune(graph, max_nodes):
    total_before = len(graph.nodes)
    truncated = {}
    if total_before <= max_nodes:
        return total_before, truncated
    ranked = sorted(
        (n for n in graph.nodes.values() if n["id"] != graph.target_id),
        key=lambda n: (_SEV_RANK.get(n["severity"], 99), _TYPE_PRIORITY.get(n["type"], 9),
                       -n["finding_count"], n["label"].lower()),
    )
    keep = {graph.target_id}
    # Reserve one slot per truncated type for its "+N more" group node.
    budget = max_nodes
    for node in ranked:
        if len(keep) < budget:
            keep.add(node["id"])
    dropped = [n for n in ranked if n["id"] not in keep]
    for node in dropped:
        truncated[node["type"]] = truncated.get(node["type"], 0) + 1
    # If group nodes would overflow the cap, drop the lowest-ranked kept nodes.
    while len(keep) + len(truncated) > max_nodes and len(keep) > 1:
        victim = next(n for n in reversed(ranked) if n["id"] in keep)
        keep.discard(victim["id"])
        truncated[victim["type"]] = truncated.get(victim["type"], 0) + 1
        dropped.append(victim)
    graph.nodes = {nid: n for nid, n in graph.nodes.items() if nid in keep}
    graph.edges = {(s, d, r) for (s, d, r) in graph.edges if s in keep and d in keep}
    # Reattach orphans (parent pruned) to the target so nothing floats.
    has_parent = {d for _s, d, _r in graph.edges}
    for node_id in list(graph.nodes):
        if node_id != graph.target_id and node_id not in has_parent:
            graph.edges.add((graph.target_id, node_id, "contains"))
    for ntype, count in sorted(truncated.items()):
        group_id = graph.add("group", "+%d %s lainnya" % (count, ntype),
                              detail={"grouped_type": ntype, "grouped_count": count})
        graph.link(graph.target_id, group_id, "contains")
    return total_before, truncated


def build_topology(target, modules=None, findings=None, max_nodes=140):
    """Build the attack-surface graph for one scan's existing results."""
    try:
        max_nodes = int(max_nodes)
    except (TypeError, ValueError):
        max_nodes = 140
    max_nodes = max(20, min(300, max_nodes))
    graph = _Graph(target)
    _ingest_modules(graph, modules if isinstance(modules, dict) else {})
    finding_total = _ingest_findings(graph, modules if isinstance(modules, dict) else {}, findings)
    _rollup_severity(graph)
    total_before, truncated = _prune(graph, max_nodes)

    nodes = sorted(graph.nodes.values(),
                   key=lambda n: (_TYPE_PRIORITY.get(n["type"], 9),
                                  _SEV_RANK.get(n["severity"], 99), n["label"].lower()))
    edges = [{"source": s, "target": d, "relation": r}
             for (s, d, r) in sorted(graph.edges)]
    by_type, by_severity = {}, {}
    for node in nodes:
        by_type[node["type"]] = by_type.get(node["type"], 0) + 1
        by_severity[node["severity"]] = by_severity.get(node["severity"], 0) + 1
    return {
        "target": _clean(target, 500),
        "nodes": nodes,
        "edges": edges,
        "summary": {
            "node_count": len(nodes),
            "edge_count": len(edges),
            "total_before_cap": total_before,
            "max_nodes": max_nodes,
            "truncated": truncated,
            "by_type": by_type,
            "by_severity": by_severity,
            "finding_total": finding_total,
            "has_data": len(nodes) > 1,
        },
    }
