"""Offline tests for the Critical Hunt core logic (core/critical.py)."""

import copy
import os
import sys
import unittest

ROOT_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT_DIR)

from core.critical import (  # noqa: E402
    CHAIN_TYPES,
    build_critical_chains,
    build_critical_summary,
    critical_hunt_profile,
    meets_severity_floor,
    prioritize_dast_vectors,
    prioritize_hosts,
    render_critical_summary_markdown,
    score_critical_host,
    score_dast_vector,
    select_dast_vectors,
    select_priority_hosts,
    validate_critical_profile,
)


def finding(title, severity="HIGH", confidence="confirmed",
            location="https://example.com/", module="DAST Injection Audit",
            detail="", **extra):
    entry = {
        "severity": severity,
        "module": module,
        "title": title,
        "location": location,
        "detail": detail,
        "confidence": confidence,
    }
    entry.update(extra)
    return entry


class ProfileTests(unittest.TestCase):
    def test_profile_is_valid_and_maps_to_existing_names(self):
        profile = critical_hunt_profile()
        self.assertEqual(validate_critical_profile(profile), [])
        self.assertEqual(profile["base_profile"], "bugbounty")
        self.assertEqual(profile["severity_floor"], "HIGH")
        # Template high/critical, DAST, auth audit and takeover modules.
        for mod_id in ("7", "9", "12", "11"):
            self.assertIn(mod_id, profile["modules"])
        self.assertEqual(profile["flags"]["severity"], ["critical", "high"])
        self.assertIn("quick-wins", profile["flags"]["template_pack"])
        self.assertEqual(profile["requires"]["auth_contexts_for_bola"], 2)
        self.assertEqual(profile["chaining"]["chain_types"], list(CHAIN_TYPES))
        pathway_ids = [p["id"] for p in profile["pathways"]]
        self.assertIn("chaining", pathway_ids)

    def test_profile_copy_is_isolated(self):
        profile = critical_hunt_profile()
        profile["modules"].append("99")
        profile["flags"]["severity"].append("low")
        fresh = critical_hunt_profile()
        self.assertNotIn("99", fresh["modules"])
        self.assertEqual(fresh["flags"]["severity"], ["critical", "high"])

    def test_validate_rejects_unknown_ids(self):
        profile = critical_hunt_profile()
        profile["modules"] = ["7", "42"]
        profile["flags"]["template_pack"] = ["no-such-pack"]
        errors = validate_critical_profile(profile)
        self.assertTrue(any("42" in e for e in errors))
        self.assertTrue(any("no-such-pack" in e for e in errors))

    def test_severity_floor(self):
        self.assertTrue(meets_severity_floor(finding("x", severity="CRITICAL")))
        self.assertTrue(meets_severity_floor(finding("x", severity="HIGH")))
        self.assertFalse(meets_severity_floor(finding("x", severity="MEDIUM")))


class HostPriorityTests(unittest.TestCase):
    def test_high_value_hosts_outrank_generic_and_low_value(self):
        hosts = [
            "www.example.com", "cdn.example.com", "api.example.com",
            "admin.example.com", "staging.example.com", "dev.example.com",
            "auth.example.com", "internal.example.com", "vpn.example.com",
            "git.example.com", "jenkins.example.com",
        ]
        ranked = prioritize_hosts(hosts)
        self.assertEqual(sorted(ranked), sorted(hosts))  # nothing dropped
        self.assertEqual(ranked[-1], "cdn.example.com")
        self.assertLess(ranked.index("api.example.com"), ranked.index("www.example.com"))
        for host in hosts[2:]:
            self.assertGreater(score_critical_host(host)[0],
                               score_critical_host("www.example.com")[0], host)

    def test_scoring_magnitudes_and_token_boundaries(self):
        score, tags = score_critical_host("api-admin.example.com", status=401)
        self.assertEqual(score, 25 + 25 + 20)  # api + admin + auth-gated
        self.assertEqual(tags, ["admin", "api", "auth-gated"])
        # Short tokens must not match inside unrelated words.
        self.assertEqual(score_critical_host("capital.example.com")[0], 0)
        self.assertLess(score_critical_host("static.example.com", status=200)[0], 0)

    def test_prober_priority_score_is_base_not_double_counted(self):
        service = {"host": "vpn.example.com", "url": "https://vpn.example.com",
                   "status": 401, "title": "-", "tech": [],
                   "priority_score": 20, "tags": ["auth-gated"]}
        score, tags = score_critical_host(service)
        self.assertEqual(score, 20 + 25)  # only the extra vpn token is added
        self.assertIn("vpn", tags)

    def test_prioritize_hosts_copies_dicts_and_is_deterministic(self):
        services = [
            {"host": "b-api.example.com", "url": "https://b-api.example.com"},
            {"host": "a-api.example.com", "url": "https://a-api.example.com"},
            {"host": "www.example.com", "url": "https://www.example.com"},
        ]
        ranked = prioritize_hosts(services)
        self.assertEqual([s["host"] for s in ranked],
                         ["a-api.example.com", "b-api.example.com", "www.example.com"])
        self.assertIn("critical_score", ranked[0])
        self.assertNotIn("critical_score", services[0])  # input untouched
        self.assertEqual(len(select_priority_hosts(services, 2)), 2)
        self.assertEqual(select_priority_hosts(services, 0), [])
        with self.assertRaises(ValueError):
            select_priority_hosts(services, -1)


class VectorPriorityTests(unittest.TestCase):
    def test_high_value_params_and_write_json_win(self):
        vectors = [
            {"method": "GET", "url": "https://example.com/search",
             "param": "q", "content_type": "form"},
            {"method": "GET", "url": "https://example.com/go",
             "param": "url", "content_type": "form"},
            {"method": "POST", "url": "https://example.com/api/users",
             "param": "id", "content_type": "json",
             "sibling_fields": {"a": 1, "b": 2, "c": 3}},
            {"method": "GET", "url": "https://example.com/page",
             "param": "next", "content_type": "form"},
        ]
        ranked = prioritize_dast_vectors(vectors)
        self.assertEqual(len(ranked), len(vectors))  # ordering only
        self.assertEqual(ranked[0]["param"], "id")
        self.assertEqual(ranked[1]["param"], "url")
        self.assertEqual(ranked[-1]["param"], "q")
        score, reasons = score_dast_vector(vectors[2])
        self.assertIn("param:id", reasons)
        self.assertIn("method:POST", reasons)
        self.assertIn("content_type:json", reasons)

    def test_upload_path_param_and_write_method_boosts(self):
        upload = {"method": "POST", "url": "https://example.com/upload",
                  "param": "file", "content_type": "multipart/form-data"}
        generic_post = {"method": "POST", "url": "https://example.com/form",
                        "param": "comment", "content_type": "form"}
        generic_get = dict(generic_post, method="GET")
        path_param = {"method": "GET", "url": "https://example.com/api/users/7",
                      "param": "id", "content_type": "path"}
        self.assertGreater(score_dast_vector(upload)[0],
                           score_dast_vector(generic_post)[0])
        self.assertGreater(score_dast_vector(generic_post)[0],
                           score_dast_vector(generic_get)[0])
        self.assertIn("path_param", score_dast_vector(path_param)[1])
        for param in ("template", "cmd", "command", "redirect", "token",
                      "auth", "json", "api", "uri", "path"):
            vec = {"method": "GET", "url": "https://example.com/x",
                   "param": param, "content_type": "form"}
            self.assertGreater(score_dast_vector(vec)[0],
                               score_dast_vector(generic_get)[0], param)

    def test_short_param_tokens_do_not_match_inside_words(self):
        for param in ("valid", "curl", "candidate"):
            vec = {"method": "GET", "url": "https://example.com/x",
                   "param": param, "content_type": "form"}
            self.assertEqual(score_dast_vector(vec)[0], 0, param)
        camel = {"method": "GET", "url": "https://example.com/x",
                 "param": "userId", "content_type": "form"}
        self.assertIn("param:id", score_dast_vector(camel)[1])

    def test_stable_order_and_explicit_budget(self):
        vectors = [
            {"method": "GET", "url": "https://example.com/%d" % i,
             "param": "q", "content_type": "form"}
            for i in range(5)
        ]
        ranked = prioritize_dast_vectors(vectors)
        self.assertEqual([v["url"] for v in ranked],
                         [v["url"] for v in vectors])  # stable for ties
        self.assertEqual(len(select_dast_vectors(vectors, 2)), 2)
        self.assertEqual(len(select_dast_vectors(vectors, None)), 5)
        with self.assertRaises(ValueError):
            select_dast_vectors(vectors, -1)


class ChainTests(unittest.TestCase):
    def chain_types(self, findings):
        return [c["chain_type"] for c in build_critical_chains(findings)]

    def test_ssrf_metadata_proven_and_cloud_context(self):
        proven = finding(
            "Server-Side Request Forgery (SSRF - Cloud Metadata)",
            severity="CRITICAL",
            location="https://example.com/fetch?url=x",
            detail="Response exposed AWS IMDS metadata keys (ami-id, instance-id)")
        chains = build_critical_chains([proven])
        self.assertEqual([c["chain_type"] for c in chains], ["ssrf_cloud_metadata"])
        self.assertEqual(chains[0]["severity"], "CRITICAL")
        self.assertEqual(chains[0]["confidence"], "confirmed")
        self.assertIn("Cloud Metadata", chains[0]["detail"])  # ingredient title
        self.assertIn("example.com/fetch", chains[0]["detail"])  # ingredient location
        self.assertEqual(len(chains[0]["chain_ingredients"]), 1)

        blind = finding("Server-Side Request Forgery (Blind OAST)",
                        location="https://example.com/fetch?url=x",
                        detail="OAST callback received")
        cloud = finding("S3 Bucket Listing Exposure",
                        location="https://example.com/assets",
                        module="Template Vulnerability Audit")
        chains = build_critical_chains([blind, cloud])
        self.assertEqual([c["chain_type"] for c in chains], ["ssrf_cloud_metadata"])
        # Reachability is inferred, not proven: capped at firm.
        self.assertEqual(chains[0]["confidence"], "firm")
        self.assertEqual(len(chains[0]["chain_ingredients"]), 2)
        # Negative: blind SSRF alone, and cloud context on another host.
        self.assertEqual(build_critical_chains([blind]), [])
        other = finding("S3 Bucket Listing Exposure",
                        location="https://unrelated.example.net/assets",
                        module="Template Vulnerability Audit")
        self.assertEqual(build_critical_chains([blind, other]), [])

    def test_open_redirect_oauth(self):
        redirect = finding("Open Redirect", severity="MEDIUM",
                           location="https://example.com/login?next=x")
        oauth = finding("OAuth2 / OIDC Missing PKCE Support Advertisement",
                        severity="MEDIUM",
                        location="https://example.com/.well-known/openid-configuration",
                        module="Authentication & Access Control")
        chains = build_critical_chains([redirect, oauth])
        self.assertEqual([c["chain_type"] for c in chains], ["open_redirect_oauth"])
        self.assertEqual(chains[0]["severity"], "HIGH")
        self.assertEqual(chains[0]["confidence"], "firm")  # capped
        # Implicit flow raises the stakes.
        implicit = finding("OAuth2 / OIDC Legacy Implicit Flow Enabled",
                           location="https://example.com/.well-known/openid-configuration",
                           module="Authentication & Access Control")
        chains = build_critical_chains([redirect, implicit])
        self.assertEqual(chains[0]["severity"], "CRITICAL")
        # Redirect on the authorize endpoint itself carries both evidences.
        on_authorize = finding(
            "Open Redirect", severity="MEDIUM",
            location="https://example.com/oauth/authorize?redirect_uri=x")
        self.assertEqual(self.chain_types([on_authorize]), ["open_redirect_oauth"])
        # Negatives: either ingredient alone.
        self.assertEqual(build_critical_chains([redirect]), [])
        self.assertEqual(build_critical_chains([oauth]), [])

    def test_takeover_cookie_scope(self):
        takeover = finding("Confirmed Subdomain Takeover (GitHub Pages)",
                           severity="CRITICAL",
                           location="old.example.com",
                           module="DNS & Email Security",
                           detail="CNAME returned unclaimed fingerprint")
        explicit = finding("Cookie 'session' Missing Flags", severity="LOW",
                           location="https://example.com/",
                           module="Security Headers & Tech",
                           detail="Set-Cookie scoped with Domain=.example.com")
        chains = build_critical_chains([takeover, explicit])
        self.assertEqual([c["chain_type"] for c in chains],
                         ["subdomain_takeover_cookie_scope"])
        self.assertEqual(chains[0]["severity"], "CRITICAL")
        self.assertEqual(chains[0]["confidence"], "confirmed")

        session = finding("Cookie 'session_id' Missing Flags", severity="LOW",
                          location="https://example.com/",
                          module="Security Headers & Tech",
                          detail="HttpOnly, Secure")
        chains = build_critical_chains([takeover, session])
        self.assertEqual(len(chains), 1)
        self.assertEqual(chains[0]["severity"], "HIGH")
        self.assertEqual(chains[0]["confidence"], "tentative")  # scope unproven

        # Negatives: generic cookie proves no scope; takeover alone; and a
        # session cookie on an unrelated domain.
        generic = finding("Cookie 'theme' Missing Flags", severity="LOW",
                          location="https://example.com/",
                          module="Security Headers & Tech",
                          detail="HttpOnly, Secure, SameSite")
        self.assertEqual(build_critical_chains([takeover, generic]), [])
        self.assertEqual(build_critical_chains([takeover]), [])
        unrelated = finding("Cookie 'session_id' Missing Flags", severity="LOW",
                            location="https://unrelated.example.net/",
                            module="Security Headers & Tech",
                            detail="HttpOnly")
        self.assertEqual(build_critical_chains([takeover, unrelated]), [])

    def test_exposed_secret_service(self):
        secret = finding("Environment Variables (.env) Exposure",
                         severity="CRITICAL",
                         location="https://example.com/.env",
                         module="Template Vulnerability Audit")
        service = finding("Docker Registry Exposure",
                          location="https://example.com/v2/",
                          module="Template Vulnerability Audit")
        chains = build_critical_chains([secret, service])
        self.assertEqual([c["chain_type"] for c in chains], ["exposed_secret_service"])
        self.assertEqual(chains[0]["severity"], "CRITICAL")
        self.assertEqual(chains[0]["confidence"], "firm")  # validity unproven
        self.assertEqual(build_critical_chains([secret]), [])
        self.assertEqual(build_critical_chains([service]), [])
        # Typed secret only chains with a matching service.
        aws = finding("AWS Credentials Exposure", severity="CRITICAL",
                      location="https://example.com/.aws/credentials",
                      module="Template Vulnerability Audit")
        jenkins = finding("Jenkins Exposure",
                          location="https://example.com/jenkins/",
                          module="Template Vulnerability Audit")
        self.assertEqual(build_critical_chains([aws, jenkins]), [])

    def test_bola_excessive_data(self):
        bola = finding("Broken Object Level Authorization (BOLA / IDOR)",
                       location="https://api.example.com/api/users/123",
                       module="Authentication & Access Control")
        bopla_same = finding(
            "API Excessive Data Exposure (BOPLA / Sensitive Properties)",
            location="https://api.example.com/api/users/123",
            module="Authentication & Access Control")
        chains = build_critical_chains([bola, bopla_same])
        self.assertEqual([c["chain_type"] for c in chains], ["bola_excessive_data"])
        self.assertEqual(chains[0]["severity"], "CRITICAL")
        self.assertEqual(chains[0]["confidence"], "confirmed")
        bopla_other = finding(
            "API Excessive Data Exposure (BOPLA / Sensitive Properties)",
            location="https://api.example.com/api/orders/9",
            module="Authentication & Access Control")
        chains = build_critical_chains([bola, bopla_other])
        self.assertEqual(chains[0]["confidence"], "firm")  # different endpoint
        self.assertEqual(build_critical_chains([bola]), [])
        self.assertEqual(build_critical_chains([bopla_same]), [])

    def test_dedupe_idempotent_and_no_mutation(self):
        bola = finding("Broken Object Level Authorization (BOLA / IDOR)",
                       location="https://api.example.com/api/users/123",
                       module="Authentication & Access Control")
        bopla = finding(
            "API Excessive Data Exposure (BOPLA / Sensitive Properties)",
            location="https://api.example.com/api/users/123",
            module="Authentication & Access Control")
        findings = [bola, dict(bola), bopla, dict(bopla)]
        snapshot = copy.deepcopy(findings)
        chains = build_critical_chains(findings)
        self.assertEqual(len(chains), 1)  # duplicates do not duplicate chains
        self.assertEqual(findings, snapshot)  # inputs untouched
        # Re-running over findings + chains must not re-chain or duplicate.
        self.assertEqual(build_critical_chains(findings + chains), chains)
        for chain in chains:
            self.assertNotIn("corroborated_by", chain)
            self.assertEqual(chain["module"], "Critical Hunt")
            self.assertTrue(chain["chain_ingredients"])

    def test_suppressed_handling(self):
        takeover = finding("Confirmed Subdomain Takeover (GitHub Pages)",
                           severity="CRITICAL", location="old.example.com",
                           module="DNS & Email Security")
        cookie = finding("Cookie 'session' Missing Flags", severity="LOW",
                         location="https://example.com/",
                         module="Security Headers & Tech",
                         detail="Set-Cookie scoped with Domain=.example.com",
                         suppressed=True, suppressed_reason="profile:bugbounty")
        # Bugbounty noise suppression must not hide chain evidence...
        self.assertEqual(len(build_critical_chains([takeover, cookie])), 1)
        # ...but an explicit ignore/triage suppression is respected.
        ignored = dict(cookie, suppressed_reason="ignore-rule")
        self.assertEqual(build_critical_chains([takeover, ignored]), [])


class SummaryTests(unittest.TestCase):
    def sample_findings(self):
        return [
            finding("SQL Injection (Error-Based)", severity="CRITICAL",
                    location="https://example.com/api/users?id=1"),
            finding("Possible RCE", severity="CRITICAL", confidence="tentative",
                    location="https://example.com/run"),
            finding("Reflected Cross-Site Scripting (XSS)",
                    location="https://example.com/search?q=x"),
            finding("Suppressed Critical", severity="CRITICAL",
                    location="https://example.com/old",
                    suppressed=True, suppressed_reason="ignore-rule"),
            finding("Missing Security Headers", severity="LOW",
                    location="https://example.com/",
                    module="Security Headers & Tech"),
        ]

    def test_summary_counts_and_lists(self):
        summary = build_critical_summary(
            findings=self.sample_findings(), auth_contexts=2, bola_tested=5)
        self.assertEqual([f["title"] for f in summary["critical_confirmed"]],
                         ["SQL Injection (Error-Based)"])
        self.assertEqual([f["title"] for f in summary["high"]],
                         ["Reflected Cross-Site Scripting (XSS)"])
        counts = summary["counts"]
        self.assertEqual(counts["total"], 4)  # suppressed excluded
        self.assertEqual(counts["critical"], 2)
        self.assertEqual(counts["critical_confirmed"], 1)
        self.assertEqual(counts["by_severity"]["LOW"], 1)
        self.assertEqual(summary["auth"]["bola_coverage"], "tested")
        self.assertFalse(any("BOLA" in n for n in summary["coverage_notes"]))

    def test_bola_coverage_notes(self):
        one = build_critical_summary(findings=[], auth_contexts=1)
        self.assertEqual(one["auth"]["bola_coverage"], "not_tested")
        self.assertTrue(any("NOT tested" in n and "not evidence" in n
                            for n in one["coverage_notes"]))
        zero = build_critical_summary(findings=[], auth_contexts=0)
        self.assertEqual(zero["auth"]["bola_coverage"], "not_tested")
        no_probes = build_critical_summary(
            findings=[], auth_contexts=2, bola_tested=0)
        self.assertEqual(no_probes["auth"]["bola_coverage"], "not_tested")
        unknown = build_critical_summary(findings=[])
        self.assertEqual(unknown["auth"]["bola_coverage"], "unknown")
        self.assertTrue(any("unknown" in n for n in unknown["coverage_notes"]))
        # bola_tested derived from the Module 12 result dict.
        modules = {"Authentication & Access Control": {"bola_tested": 4,
                                                      "findings": []}}
        derived = build_critical_summary(findings=[], modules=modules)
        self.assertEqual(derived["auth"]["bola_coverage"], "tested")
        self.assertEqual(derived["auth"]["bola_tested"], 4)

    def test_module_and_coverage_notes(self):
        summary = build_critical_summary(
            findings=[], modules={"DAST Injection Audit": {"findings": []}},
            auth_contexts=2, bola_tested=3,
            coverage={"status": "DEGRADED", "coverage_score": 55,
                      "summary": "WAF blocked probes.",
                      "warnings": ["Rate limiting affected requests."]})
        notes = "\n".join(summary["coverage_notes"])
        self.assertIn("Template Vulnerability Audit", notes)
        self.assertIn("DNS & Email Security", notes)
        self.assertNotIn("DAST injection pathway is not evidenced", notes)
        self.assertIn("DEGRADED", notes)
        self.assertIn("Rate limiting", notes)

    def test_summary_from_modules_only(self):
        modules = {
            "DAST Injection Audit": {"findings": [{
                "type": "SQL Injection (Error-Based)", "severity": "CRITICAL",
                "url": "https://example.com/api/users?id=1",
                "evidence": "MySQL error", "confidence": "confirmed"}]},
        }
        summary = build_critical_summary(modules=modules, auth_contexts=2,
                                         bola_tested=1)
        self.assertEqual(summary["counts"]["critical_confirmed"], 1)

    def test_markdown_renderer_escapes_scan_data(self):
        evil = finding("Bad | `code` <script>alert(1)</script>",
                       severity="CRITICAL",
                       location="https://example.com/a|b`c")
        summary = build_critical_summary(findings=[evil], auth_contexts=1)
        md = render_critical_summary_markdown(summary)
        self.assertIn("## Critical Hunt Summary", md)
        self.assertIn("### Confirmed Critical Findings", md)
        self.assertIn("### Coverage Notes", md)
        self.assertIn("NOT tested", md)
        self.assertIn("\\|", md)
        self.assertIn("&lt;script&gt;", md)
        self.assertNotIn("<script>", md)
        # A raw findings list is accepted too.
        self.assertIn("Critical Hunt Summary",
                      render_critical_summary_markdown([evil]))


if __name__ == "__main__":
    unittest.main()
