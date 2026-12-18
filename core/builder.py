from typing import Any

import yaml


DNS_CONFIG: dict[str, Any] = {
    "enable": True,
    "prefer-h3": False,
    "ipv6": False,
    "use-hosts": True,
    "use-system-hosts": True,
    "respect-rules": True,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.1/16",
    "fake-ip-filter-mode": "blacklist",
    "fake-ip-filter": [
        "*.lan", "*.local", "localhost",
        "time.*.com", "time.*.gov", "time.*.apple.com", "time-ios.apple.com",
        "time1.*.com", "time2.*.com", "time3.*.com", "time4.*.com",
        "time5.*.com", "time6.*.com", "time7.*.com",
        "ntp.*.com", "ntp1.*.com", "ntp2.*.com", "ntp3.*.com", "ntp4.*.com",
        "ntp5.*.com", "ntp6.*.com", "ntp7.*.com", "*.pool.ntp.org",
        "+.push.apple.com",
        "+.stun.*.*", "+.stun.*.*.*", "+.stun.*.*.*.*", "+.stun.*.*.*.*.*",
        "+.stun.playstation.net",
        "lens.l.google.com", "*.n.n.srv.nintendo.net",
        "xbox.*.*.microsoft.com", "*.*.xboxlive.com",
        "*.msftncsi.com", "*.msftconnecttest.com",
        "WORKGROUP",
        # Российские домены — без fake-ip, резолвим через direct-nameserver
        "+.ru", "+.xn--p1ai", "+.su",
        "+.yandex", "+.ya.ru", "+.yandex.ru", "+.yandex.net",
        "+.vk.com", "+.vk.me", "+.vkuseraudio.net", "+.vkuserlive.net",
        "+.mail.ru", "+.list.ru", "+.bk.ru", "+.inbox.ru", "+.internet.ru",
        "+.ok.ru", "+.mycdn.me",
    ],
    "cache-algorithm": "arc",
    # Bootstrap DNS — резолвит адреса самих DoH-серверов
    "default-nameserver": [
        "77.88.8.8", "77.88.8.1", "77.88.8.2", "77.88.8.3", "77.88.8.88",
        "8.8.8.8", "8.8.4.4",
    ],
    # Основной DNS для зарубежного трафика (через прокси)
    "nameserver": [
        "https://dns.google/dns-query",
        "https://cloudflare-dns.com/dns-query",
        "https://dns.quad9.net/dns-query",
    ],
    # DNS для резолва адресов прокси-серверов
    "proxy-server-nameserver": [
        "77.88.8.8", "77.88.8.1", "77.88.8.2", "77.88.8.3", "77.88.8.88",
        "8.8.8.8", "8.8.4.4", "system",
    ],
    # DNS для DIRECT-трафика (российские сайты, банки)
    "direct-nameserver": [
        "77.88.8.8", "77.88.8.1", "77.88.8.2", "77.88.8.3", "77.88.8.88",
        "https://common.dot.dns.yandex.net/dns-query",
        "system",
    ],
    "direct-nameserver-follow-policy": False,
}


SNIFFER_CONFIG: dict[str, Any] = {
    "enable": True,
    "force-dns-mapping": True,
    "parse-pure-ip": True,
    "override-destination": False,
    "sniff": {
        "HTTP": {"ports": [80, "8080-8880"], "override-destination": True},
        "TLS": {"ports": [443, 8443]},
        "QUIC": {"ports": [443, 8443]},
    },
}


# QUIC (UDP/443) режем только у видеосервисов: через прокси он часто
# рвётся, а клиент молча ждёт вместо отката на TCP. Формат — логическое
# AND с NETWORK: четвёртый позиционный параметр в Clash не поддерживается.
# Если Karing ругается на правила — поставь QUIC_BLOCK_ENABLED = False.
QUIC_BLOCK_ENABLED = True

QUIC_BLOCK_RULES: list[str] = [
    "AND,((NETWORK,udp),(DOMAIN-SUFFIX,youtube.com)),REJECT",
    "AND,((NETWORK,udp),(DOMAIN-SUFFIX,googlevideo.com)),REJECT",
    "AND,((NETWORK,udp),(DOMAIN-SUFFIX,ytimg.com)),REJECT",
    "AND,((NETWORK,udp),(DOMAIN-SUFFIX,ggpht.com)),REJECT",
    "AND,((NETWORK,udp),(DOMAIN-SUFFIX,instagram.com)),REJECT",
    "AND,((NETWORK,udp),(DOMAIN-SUFFIX,cdninstagram.com)),REJECT",
]

BASE_RULES: list[str] = [
    # Локальные и служебные
    "DOMAIN-SUFFIX,localhost,DIRECT",
    "DOMAIN-SUFFIX,local,DIRECT",
    "DOMAIN-SUFFIX,lan,DIRECT",
    "DOMAIN-REGEX,^[^.]+$,DIRECT",
    "IP-CIDR,127.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
    "IP-CIDR,172.16.0.0/12,DIRECT,no-resolve",
    "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,169.254.0.0/16,DIRECT,no-resolve",
    "IP-CIDR,100.64.0.0/10,DIRECT,no-resolve",
    "IP-CIDR6,::1/128,DIRECT,no-resolve",
    "IP-CIDR6,fc00::/7,DIRECT,no-resolve",
    "IP-CIDR6,fe80::/10,DIRECT,no-resolve",
    # Российские домены — DIRECT
    "DOMAIN-SUFFIX,ru,DIRECT",
    "DOMAIN-SUFFIX,xn--p1ai,DIRECT",
    "DOMAIN-SUFFIX,su,DIRECT",
    "GEOSITE,category-ru,DIRECT",
    "GEOIP,RU,DIRECT",
] + (QUIC_BLOCK_RULES if QUIC_BLOCK_ENABLED else [])


INTERNAL_PREFIX = "_"


def _clean_proxy(p: dict[str, Any]) -> dict[str, Any]:
    cleaned = {k: v for k, v in p.items() if not k.startswith(INTERNAL_PREFIX)}
    # Пробрасываем метрики в YAML как x-поля (Karing/Mihomo их игнорирует).
    speed = p.get("_speed_mbps")
    if speed:
        cleaned["x-speed-mbps"] = round(float(speed), 2)
    downloaded = p.get("_downloaded_bytes")
    if downloaded:
        cleaned["x-downloaded-kb"] = int(downloaded) // 1024
    return cleaned


def build_subscription(
    proxies: list[dict[str, Any]],
    group_prefix: str = "BlackFast",
    block_us_ca: bool = False,
) -> str:
    cleaned = [_clean_proxy(p) for p in proxies]
    for p in cleaned:
        p["udp"] = True  # Принудительно включаем UDP для совместимости
    auto_name = f"{group_prefix} Auto"
    manual_name = f"{group_prefix} Manual"
    rules = list(BASE_RULES)
    if block_us_ca:
        rules.extend([
            "GEOIP,US,REJECT",
            "GEOIP,CA,REJECT",
        ])
    rules.append(f"MATCH,{manual_name}")
    config: dict[str, Any] = {
        "mode": "rule",
        "unified-delay": True,
        "tcp-concurrent": True,
        "keep-alive-idle": 60,
        "keep-alive-interval": 15,
        "disable-keep-alive": False,
        "profile": {
            "store-selected": True,
            "store-fake-ip": True,
        },
        "dns": DNS_CONFIG,
        "sniffer": SNIFFER_CONFIG,
        "proxies": cleaned,
        "proxy-groups": [
            {
                "name": auto_name,
                "type": "fallback",
                "include-all": True,
                "exclude-type": "Direct|Reject|RejectDrop|Compatible|Pass|Dns",
                "url": "http://www.gstatic.com/generate_204",
                "interval": 60,
                "lazy": True,
                "timeout": 3000,
                "max-failed-times": 2,
                "expected-status": 204,
            },
            {
                "name": f"{group_prefix} Fastest",
                "type": "url-test",
                "include-all": True,
                "exclude-type": "Direct|Reject|RejectDrop|Compatible|Pass|Dns",
                "url": "http://www.gstatic.com/generate_204",
                "interval": 180,
                "tolerance": 50,
            },
            {
                "name": manual_name,
                "type": "select",
                "proxies": [auto_name, f"{group_prefix} Fastest"],
                "include-all": True,
                "exclude-type": "Direct|Reject|RejectDrop|Compatible|Pass|Dns",
                "default-selected": auto_name,
            },
            {
                "name": "GLOBAL",
                "type": "select",
                "proxies": [auto_name, f"{group_prefix} Fastest", manual_name],
                "default-selected": auto_name,
            },
        ],
        "rules": rules,
    }
    return yaml.dump(
        config,
        allow_unicode=True,
        sort_keys=False,
        default_flow_style=False,
        width=4096,
    )