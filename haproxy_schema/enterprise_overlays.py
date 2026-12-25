"""Versioned syntax supplied by optional HAProxy Enterprise modules.

The Enterprise configuration manual documents the core loader, but optional
modules register their syntax at runtime and therefore do not appear in the OSS
``-dkall`` dump. Keep that syntax in an explicit overlay instead of pretending
the OSS runtime inventory is complete for HAPEE.
"""

from __future__ import annotations

from .action_parser import ActionDoc
from .dconv_bridge import KeywordDoc, KeywordVariantDoc
from .dkall_parser import DkallParseResult
from .doc_parser import DocParseResult
from .sample_doc_parser import SampleDoc

_ENTERPRISE_DOC_BASE = "https://www.haproxy.com/documentation/haproxy-enterprise/enterprise-modules"
_OIDC_DOC = f"{_ENTERPRISE_DOC_BASE}/single-sign-on/sso-openid-connect/"
_SAML_DOC = f"{_ENTERPRISE_DOC_BASE}/single-sign-on/sso-saml-native/"
_UDP_DOC = f"{_ENTERPRISE_DOC_BASE}/udp-load-balancing/reference/"
_HTMLDOM_DOC = f"{_ENTERPRISE_DOC_BASE}/response-body-injection/"
_RHI_DOC = f"{_ENTERPRISE_DOC_BASE}/active-active/route-health-injection/"
_OTEL_DOC = f"{_ENTERPRISE_DOC_BASE}/opentelemetry/"
_CRTSTORE_DOC = f"{_ENTERPRISE_DOC_BASE}/crt-store-updates/"
_51D_DOC = f"{_ENTERPRISE_DOC_BASE}/device-detection/51degrees/"
_BOTMGMT_DOC = "https://customer-docs.haproxy.com/bot-management/bot-management-module/"
_CAPTCHA_DOC = "https://customer-docs.haproxy.com/bot-management/captcha-modules/"
_WAF_DOC = "https://customer-docs.haproxy.com/web-application-firewall/"

_OIDC_NAMES = {
    "oidc-sso",
    "oidc-sso-dir",
    "auth-ep-uri",
    "client-id",
    "cookie-sec-1",
    "cookie-sec-2",
    "cur-cookie-sec",
    "discovery",
    "discovery-uri",
    "end-sess-ep-uri",
    "issuer",
    "jwks-uri",
    "jwt-alg",
    "logout-uri",
    "mac-secret",
    "no-referer-check",
    "post-logout-redirect-uri",
    "public-jwks-keys",
    "redirect-uri",
}
_UDP_NAMES = {
    "accepted-payload-size",
    "dgram-bind",
    "hash-balance-factor",
    "hash-type",
    "option persist",
    "option udp-check",
    "proxy-requests",
    "proxy-responses",
    "timeout check",
    "udp-check",
    "udp-request",
}
_SAML_NAMES = {"saml-sso", "saml-sso-load"}
_RHI_NAMES = {
    "hold-time",
    "local-as",
    "local-id",
    "neighbor",
    "next-hop-ipv4",
    "next-hop-ipv6",
    "rhi-announce",
    "rhi-config",
    "rhi-legacy-config",
    "timeout graceful-restart",
    "timeout keepalive",
    "timeout min-update-interval",
    "timeout open",
    "timeout reconnect",
}
_BOTMGMT_NAMES = {
    "botmgmt",
    "botmgmt-data-file",
    "botmgmt-evaluate",
    "score-version",
    "track",
    "track-defaults",
    "track-peers",
}
_CAPTCHA_NAMES = {
    "altcha-challenge-url",
    "altcha-js-url",
    "altcha-verify-url",
    "api-key",
    "callback-token",
    "callback-token-lf",
    "callback-valid-time",
    "cap-challenge-url",
    "cap-js-url",
    "cap-verify-url",
    "captcha",
    "captcha.callback_token",
    "cookie-domain",
    "cookie-expires",
    "cookie-max-age",
    "cookie-name",
    "cookie-path",
    "cookie-samesite",
    "cookie-secure",
    "cust-html-file",
    "cust-html-file-lf",
    "html-file",
    "log-level",
    "on-error",
    "provider",
    "public-key",
    "secret-key",
    "site-key",
}
_WAF_NAMES = {
    "analyze",
    "analyze-acl",
    "analyzer-cache",
    "body-limit",
    "crs",
    "iwe",
    "json-levels",
    "learning",
    "learning-mode",
    "log-host-header-len",
    "rules-file",
    "rules-path",
    "use-large-buffer",
    "waf",
    "waf-body-limit",
    "waf-evaluate",
    "waf-load",
}
_51D_NAMES = {"51d-set-property-vars", "51degrees-update"}
_HTMLDOM_SIGNATURE = (
    "filter htmldom [mode relaxed|strict] "
    "<html-prepend|html-append|head-prepend|head-append|"
    "title-prepend|title-append|body-prepend|body-append> <log-format>"
)
_HTMLDOM_DESCRIPTION = (
    "Inject content into an HTML response. Optional mode is relaxed (default) or "
    "strict. The action selects html, head, title, or body prepend/append, and "
    "the content is a log-format string."
)
_OTEL_SIGNATURE = "filter opentelemetry id <id> config <file>"
_OTEL_DESCRIPTION = (
    "Enable the HAProxy Enterprise OpenTelemetry filter. id names this filter "
    "instance and config is the instrumentation file."
)


def enterprise_module_docs_url(name: str) -> str:
    if name == "htmldom":
        return _HTMLDOM_DOC
    if name == "opentelemetry":
        return _OTEL_DOC
    if name in _OIDC_NAMES:
        return f"{_OIDC_DOC}#{name}"
    if name in _UDP_NAMES:
        return f"{_UDP_DOC}#{name.replace(' ', '-')}"
    if name in _SAML_NAMES:
        return f"{_SAML_DOC}#{name}"
    if name in _RHI_NAMES:
        return f"{_RHI_DOC}#{name.replace(' ', '-')}"
    if name in _BOTMGMT_NAMES:
        return _BOTMGMT_DOC
    if name in _CAPTCHA_NAMES:
        return _CAPTCHA_DOC
    if name in _WAF_NAMES or name.startswith("iwe ") or name.startswith("crs "):
        return _WAF_DOC
    if name in _51D_NAMES:
        return f"{_51D_DOC}#{name}"
    if name == "update":
        return f"{_CRTSTORE_DOC}#update"
    return ""


def _add_keyword(
    doc: DocParseResult,
    name: str,
    signature: str,
    sections: tuple[str, ...],
    description: str,
) -> None:
    doc.signatures.setdefault(name, [])
    if signature not in doc.signatures[name]:
        doc.signatures[name].append(signature)
    for section in sections:
        doc.section_keywords.setdefault(section, set()).add(name)
    keyword_doc = doc.keyword_docs.setdefault(name, KeywordDoc(name=name))
    variant = KeywordVariantDoc(
        chapter="enterprise-module",
        sections=list(sections),
        signatures=[signature],
        description=description,
    )
    keyword_doc.variants.append(variant)
    doc.hapee_only_keywords.add(name)


def _add_action(
    doc: DocParseResult,
    name: str,
    signature: str,
    ruleset: str,
    group: str,
    description: str,
) -> None:
    doc.action_reference[name] = ActionDoc(
        name=name,
        signature=signature,
        description=description,
        rulesets=[ruleset],
        docs_keyword=name,
        chapter="enterprise-module",
    )
    doc.action_matrix.setdefault(group, set()).add(name)


def _extend_action(
    doc: DocParseResult,
    name: str,
    ruleset: str,
    group: str,
) -> None:
    action = doc.action_reference[name]
    if ruleset not in action.rulesets:
        action.rulesets.append(ruleset)
    doc.action_matrix.setdefault(group, set()).add(name)


def _add_sample_fetch(
    doc: DocParseResult,
    name: str,
    signature: str,
    description: str,
) -> None:
    doc.sample_reference.fetches[name] = SampleDoc(
        name=name,
        signature=signature,
        description=description,
        chapter="enterprise-module",
    )


def _add_filter_docs(
    doc: DocParseResult,
    name: str,
    signature: str,
    description: str,
) -> None:
    _add_keyword(
        doc,
        name,
        signature,
        ("frontend", "listen", "backend"),
        description,
    )


def _add_51degrees_module(doc: DocParseResult, version: tuple[int, int]) -> None:
    _add_keyword(
        doc,
        "51degrees-update",
        "51degrees-update url <url> [delay <time>] [log]",
        ("global",),
        "Download and refresh the 51Degrees device-detection database from a URL.",
    )
    if version >= (3, 4) and "51d-set-property-vars" not in doc.action_matrix.get(
        "http_request_actions", set()
    ):
        _add_action(
            doc,
            "51d-set-property-vars",
            "51d-set-property-vars(<scope>,<prefix>) [if|unless <condition>]",
            "http-request",
            "http_request_actions",
            "Set variables from 51Degrees properties listed in 51degrees-property-name-list.",
        )


def _add_udp_module(doc: DocParseResult, version: tuple[int, int]) -> None:
    directives = {
        "balance": "balance <algorithm> [arguments]",
        "dgram-bind": "dgram-bind <address>[:port]",
        "maxconn": "maxconn <connections>",
        "option tcp-check": "option tcp-check",
        "option udp-check": "option udp-check",
        "proxy-requests": "proxy-requests <number>",
        "proxy-responses": "proxy-responses <number>",
        "server": "server <name> <address>[:port] [param*]",
        "source": "source <address>[:port] [usesrc <address>]",
        "tcp-check": "tcp-check <action> [arguments]",
        "timeout client": "timeout client <timeout>",
        "timeout server": "timeout server <timeout>",
        "use-server": "use-server <server> if|unless <condition>",
    }
    if version >= (3, 0):
        directives.update(
            {
                "log": "log <address> [len <length>] [format <format>] [facility <facility>]",
                "log-tag": "log-tag <string>",
            }
        )
    if version >= (3, 1):
        directives.update(
            {
                "hash-balance-factor": "hash-balance-factor <factor>",
                "hash-type": "hash-type <method> <function> <modifier>",
            }
        )
    if version >= (3, 2):
        directives.update(
            {
                "accepted-payload-size": "accepted-payload-size <bytes>",
                "acl": "acl <name> <criterion> [flags] [operator] <value>",
                "default-server": "default-server [param*]",
                "option persist": "option persist",
            }
        )
    if version >= (3, 4):
        directives.update(
            {
                "timeout check": "timeout check <timeout>",
                "track": "track <backend>/<server>",
                "udp-check": "udp-check send <string>|send-binary <hexstring>|expect [!] <match> <pattern>",
                "udp-request": "udp-request <action> [if|unless <condition>]",
            }
        )
        _add_sample_fetch(
            doc,
            "req.payload",
            "req.payload(<offset>,<length>)",
            "Returns the UDP datagram payload for the current udp-lb request.",
        )
        _add_sample_fetch(
            doc,
            "req.len",
            "req.len",
            "Returns the UDP datagram payload length for the current udp-lb request.",
        )
    for name, signature in directives.items():
        _add_keyword(
            doc,
            name,
            signature,
            ("udp-lb",),
            "Directive provided by the HAProxy Enterprise UDP load-balancing module.",
        )


def _add_oidc_module(doc: DocParseResult) -> None:
    _add_keyword(
        doc,
        "oidc-sso-dir",
        "oidc-sso-dir <directory>",
        ("global",),
        "Default directory for certificates and keys used by the OpenID Connect SSO module.",
    )
    directives = {
        "auth-ep-uri": "auth-ep-uri <uri>",
        "client-id": "client-id <client-id>",
        "cookie": "cookie domain <domain> [secure] [httponly] [maxlife <life>]",
        "cookie-sec-1": "cookie-sec-1 <secret>",
        "cookie-sec-2": "cookie-sec-2 <secret>",
        "cur-cookie-sec": "cur-cookie-sec <1|2>",
        "crt": "crt <filename>",
        "discovery": "discovery <on|off>",
        "discovery-uri": "discovery-uri <uri>",
        "end-sess-ep-uri": "end-sess-ep-uri <uri>",
        "issuer": "issuer <uri>",
        "jwks-uri": "jwks-uri <uri>",
        "jwt-alg": "jwt-alg <algorithm>",
        "key": "key <filename>",
        "logout-uri": "logout-uri <uri>",
        "mac-secret": "mac-secret <secret>",
        "no-referer-check": "no-referer-check",
        "post-logout-redirect-uri": "post-logout-redirect-uri <uri>",
        "public-jwks-keys": "public-jwks-keys <filename>",
        "redirect-uri": "redirect-uri <uri>",
    }
    for name, signature in directives.items():
        _add_keyword(
            doc,
            name,
            signature,
            ("oidc-sso",),
            "Directive provided by the HAProxy Enterprise OpenID Connect SSO module.",
        )
    _add_action(
        doc,
        "oidc-sso",
        "oidc-sso <section> [if|unless <condition>]",
        "http-request",
        "http_request_actions",
        "Require authentication using a named OpenID Connect SSO section.",
    )
    # The response action shares the same name and is represented in both
    # groups; one ActionDoc retains both valid rulesets.
    _extend_action(doc, "oidc-sso", "http-response", "http_response_actions")


def _add_saml_module(doc: DocParseResult, version: tuple[int, int]) -> None:
    _add_keyword(
        doc,
        "saml-sso-load",
        "saml-sso-load <templates-directory> <configuration-file>",
        ("global",),
        "Load the templates and configuration used by the native SAML SSO module.",
    )
    _add_action(
        doc,
        "saml-sso",
        "saml-sso <application> [if|unless <condition>]",
        "http-request",
        "http_request_actions",
        "Authenticate a request using an application from the SAML module configuration.",
    )
    _extend_action(doc, "saml-sso", "http-response", "http_response_actions")
    if version >= (3, 2):
        _extend_action(doc, "saml-sso", "http-after-response", "http_after_response_actions")


def _waf_34_iwe_directives() -> dict[str, str]:
    return {
        "iwe args-limit": "iwe args-limit <number>",
        "iwe body-limit": "iwe body-limit <bytes>",
        "iwe content-limit": "iwe content-limit <number>",
        "iwe json-args-limit": "iwe json-args-limit <number>",
        "iwe json-levels": "iwe json-levels <levels>",
        "iwe log": "iwe log [arguments]",
        "iwe max-matches-captured": "iwe max-matches-captured <number>",
        "iwe max-matches-logged": "iwe max-matches-logged <number>",
        "iwe max-matches-processed": "iwe max-matches-processed <number>",
        "iwe mime-check": "iwe mime-check",
        "iwe name-limit": "iwe name-limit <number>",
        "iwe rules-file": "iwe rules-file <file>",
        "iwe xml": "iwe xml <mode>",
        "iwe xml-levels": "iwe xml-levels <number>",
    }


def _waf_34_crs_profile_directives() -> dict[str, str]:
    return {
        "crs args-limit": "crs args-limit <number>",
        "crs audit-to-syslog": "crs audit-to-syslog",
        "crs audit-update-status": "crs audit-update-status",
        "crs json-args-limit": "crs json-args-limit <number>",
        "crs rule-profile": "crs rule-profile <threshold>",
        "crs rules-file": "crs rules-file <file>",
        "crs timeout": "crs timeout <timeout>",
        "crs timeout-disruptive": "crs timeout-disruptive [deny_status <status>]",
        "crs timeout-rule": "crs timeout-rule <timeout>",
        "crs use-unique-id-format": "crs use-unique-id-format",
        "crs use-vars": "crs use-vars",
        "crs wait-for-headers": "crs wait-for-headers",
    }


def _waf_34_crs_global_directives() -> dict[str, str]:
    return {
        "crs max-cpu-action": "crs max-cpu-action <deny|pass>",
        "crs max-cpu-backoff-delay": "crs max-cpu-backoff-delay <delay>",
        "crs max-cpu-backoff-retries": "crs max-cpu-backoff-retries <number>",
        "crs max-cpu-period": "crs max-cpu-period <time>",
        "crs max-cpu-usage": "crs max-cpu-usage <number>",
    }


def _add_waf_module(doc: DocParseResult, dkall: DkallParseResult, version: tuple[int, int]) -> None:
    # The WAF module predates all releases supported by this project.
    dkall.filters.add("waf")
    for name, signature in {
        "waf-body-limit": "waf-body-limit <bytes>",
        "waf-load": "waf-load <arguments>",
    }.items():
        _add_keyword(
            doc,
            name,
            signature,
            ("global",),
            "Directive provided by the HAProxy Enterprise Web Application Firewall module.",
        )

    if version < (3, 2):
        return

    common = {
        "body-limit": "body-limit <bytes>",
        "rules-file": "rules-file <file>",
    }
    profile = {
        **common,
        "analyze": "analyze <request|response|both>",
        "analyze-acl": "analyze-acl <acl>",
        "learning": "learning <on|off>",
        "learning-mode": "learning-mode <on|off>",
    }
    waf_global = {
        **common,
        "analyzer-cache": "analyzer-cache <entries>",
        "json-levels": "json-levels <levels>",
        "log-host-header-len": "log-host-header-len <bytes>",
        "rules-path": "rules-path <directory>",
    }
    if version >= (3, 4):
        iwe = _waf_34_iwe_directives()
        profile.update(iwe)
        profile.update(_waf_34_crs_profile_directives())
        profile.update(
            {
                "log": "log <address> [arguments]",
                "no log": "no log",
            }
        )
        waf_global.update(iwe)
        waf_global.update(_waf_34_crs_global_directives())
        waf_global.update(
            {
                "log": "log <address> [arguments]",
                "no log": "no log",
                "use-large-buffer": "use-large-buffer",
            }
        )
    for section, directives in (("waf-profile", profile), ("waf-global", waf_global)):
        for name, signature in directives.items():
            _add_keyword(
                doc,
                name,
                signature,
                (section,),
                "Directive provided by the HAProxy Enterprise Web Application Firewall module.",
            )
    _add_action(
        doc,
        "waf-evaluate",
        "waf-evaluate [profile <name>] [if|unless <condition>]",
        "http-request",
        "http_request_actions",
        "Evaluate a request on demand with the Enterprise Web Application Firewall.",
    )


def _add_bot_management_module(
    doc: DocParseResult,
    dkall: DkallParseResult,
) -> None:
    dkall.filters.add("botmgmt")
    _add_keyword(
        doc,
        "botmgmt-data-file",
        "botmgmt-data-file <file>",
        ("global",),
        "Load the reputation data used by the HAProxy Enterprise Bot Management module.",
    )
    for name, signature in {
        "score-version": "score-version <version>",
        "source": "source <type> <sample-expression>",
        "track": "track <mode>",
        "track-defaults": "track-defaults [size <entries>] [expire <time>] [period <time>]",
        "track-peers": "track-peers <peers-section>",
    }.items():
        _add_keyword(
            doc,
            name,
            signature,
            ("botmgmt-profile",),
            "Directive provided by the HAProxy Enterprise Bot Management module.",
        )
    _add_action(
        doc,
        "botmgmt-evaluate",
        "botmgmt-evaluate [profile <name>] [if|unless <condition>]",
        "http-request",
        "http_request_actions",
        "Evaluate a request on demand with the HAProxy Enterprise Bot Management module.",
    )


def _add_captcha_module(doc: DocParseResult, version: tuple[int, int]) -> None:
    directives = {
        "api-key": "api-key <key>",
        "cust-html-file": "cust-html-file <file>",
        "html-file": "html-file <file>",
        "mode": "mode <provider>",
        "provider": "provider <provider>",
        "public-key": "public-key <key>",
        "secret-key": "secret-key <key>",
        "site-key": "site-key <key>",
    }
    if version >= (3, 2):
        directives.update(
            {
                "cookie-domain": "cookie-domain <domain>",
                "cookie-expires": "cookie-expires <date>",
                "cookie-max-age": "cookie-max-age <seconds>",
                "cookie-path": "cookie-path <path>",
                "cookie-samesite": "cookie-samesite <strict|lax|none>",
                "cookie-secure": "cookie-secure <on|off>",
                "on-error": "on-error <allow|deny>",
            }
        )
    if version >= (3, 4):
        directives.update(
            {
                "altcha-challenge-url": "altcha-challenge-url <url>",
                "altcha-js-url": "altcha-js-url <url>",
                "altcha-verify-url": "altcha-verify-url <url>",
                "callback-token": "callback-token <expr>",
                "callback-token-lf": "callback-token-lf <fmt>",
                "callback-valid-time": "callback-valid-time <sec>",
                "cap-challenge-url": "cap-challenge-url <url>",
                "cap-js-url": "cap-js-url <url>",
                "cap-verify-url": "cap-verify-url <url>",
                "cookie-name": "cookie-name <name>",
                "cust-html-file-lf": "cust-html-file-lf <file>",
                "log-level": "log-level <emerg|alert|crit|err|warning|notice|info|debug|silent>",
                "mode": "mode <recaptcha|hcaptcha|friendly|turnstile|altcha|cap|custom>",
            }
        )
        _add_action(
            doc,
            "captcha",
            "captcha(<captcha_section>) [if|unless <condition>]",
            "http-response",
            "http_response_actions",
            "Serve or complete a named Captcha challenge on the HTTP response.",
        )
        _add_sample_fetch(
            doc,
            "captcha.callback_token",
            "captcha.callback_token(<captcha_section>)",
            "Returns the Captcha callback token generated for the named captcha section.",
        )
    for name, signature in directives.items():
        _add_keyword(
            doc,
            name,
            signature,
            ("captcha",),
            "Directive provided by the HAProxy Enterprise Captcha module.",
        )


def _add_rhi_module(doc: DocParseResult) -> None:
    directives = {
        "acl": "acl <name> <criterion> [flags] [operator] <value>",
        "hold-time": "hold-time <seconds>",
        "local-as": "local-as <as-number>",
        "local-id": "local-id <ipv4-or-uint32>",
        "log": "log global|<target> [arguments]",
        "neighbor": "neighbor <name> <address> [as <number>] [local-pref <number>] [metric <number>] [source <address>] [namespace <name>] [tcp-md5sig <password>]",
        "next-hop-ipv4": "next-hop-ipv4 <address>",
        "next-hop-ipv6": "next-hop-ipv6 <address>",
        "rhi-announce": "rhi-announce auto|label <name>|addrs <network> [arguments] [if|unless <condition>]",
        "rhi-config": "rhi-config <file>",
        "rhi-legacy-config": "rhi-legacy-config <file>",
        "timeout connect": "timeout connect <timeout>",
        "timeout graceful-restart": "timeout graceful-restart <timeout>",
        "timeout keepalive": "timeout keepalive <timeout>",
        "timeout min-update-interval": "timeout min-update-interval <timeout>",
        "timeout open": "timeout open <timeout>",
        "timeout reconnect": "timeout reconnect <timeout>",
    }
    for name, signature in directives.items():
        _add_keyword(
            doc,
            name,
            signature,
            ("rhi-bgp",),
            "Directive provided by the HAProxy Enterprise Route Health Injection module.",
        )


def _add_opentelemetry_module(doc: DocParseResult, dkall: DkallParseResult) -> None:
    dkall.filters.add("opentelemetry")
    _add_filter_docs(doc, "opentelemetry", _OTEL_SIGNATURE, _OTEL_DESCRIPTION)


def _add_crt_store_update_module(doc: DocParseResult) -> None:
    _add_keyword(
        doc,
        "update",
        "update url <url> [delay <seconds>] [retry-delay <seconds>] [format <jwk|pem>] [name <name>]",
        ("crt-store",),
        "Fill and refresh a named certificate store from a remote JWKS or PEM URL.",
    )


def apply_enterprise_module_overlays(
    version: str,
    doc: DocParseResult,
    dkall: DkallParseResult,
) -> None:
    """Add optional module syntax available in the selected HAPEE release."""
    # Response-body injection predates every supported r1 release.
    dkall.filters.add("htmldom")
    _add_filter_docs(doc, "htmldom", _HTMLDOM_SIGNATURE, _HTMLDOM_DESCRIPTION)

    base = tuple(int(part) for part in version.removesuffix("r1").split("."))
    _add_waf_module(doc, dkall, base)
    _add_51degrees_module(doc, base)
    if base >= (2, 8):
        _add_udp_module(doc, base)
    if base >= (3, 0):
        _add_saml_module(doc, base)
        _add_bot_management_module(doc, dkall)
        _add_captcha_module(doc, base)
    if base >= (3, 2):
        _add_oidc_module(doc)
        _add_rhi_module(doc)
        _add_opentelemetry_module(doc, dkall)
    if base >= (3, 4):
        _add_crt_store_update_module(doc)
