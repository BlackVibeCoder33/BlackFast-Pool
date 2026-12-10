"""Фильтр «фейковых» скоростей через CloudFlare.

Публичные подписки часто содержат прокси, чей IP принадлежит CloudFlare.
Через них `dl.google.com` (тоже на CF) отдаётся из кэша с космической
скоростью (500–1200 Mbps), но при реальном трафике (YouTube, Telegram)
такой прокси либо умирает, либо даёт 1–5 Mbps.

Отсеиваем такие серверы после speed-test, до формирования профилей.
"""
import ipaddress
from typing import Any

from loguru import logger


CDN_RANGES = [
    # CloudFlare IPv4
    "104.16.0.0/13", "104.24.0.0/14",
    "172.64.0.0/13", "162.158.0.0/15",
    "173.245.48.0/20", "103.21.244.0/22",
    "103.22.200.0/22", "103.31.4.0/22",
    "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20",
    "197.234.240.0/22", "198.41.128.0/17",
    "131.0.72.0/22",
    # CloudFlare Spectrum / WARP — видели в отчёте 09.12:
    # 8.6.112.0, 170.114.52.2, 170.114.45.6 определялись как US.
    "8.6.112.0/21",
    "170.114.0.0/16",
    # CloudFlare IPv6
    "2400:cb00::/32",
    "2405:8100::/32", "2405:b500::/32",
    "2606:4700::/32", "2803:f800::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
]

_CDN_NETWORKS = [ipaddress.ip_network(n) for n in CDN_RANGES]


def _is_cdn_ip(server: str) -> bool:
    if not server:
        return False
    try:
        ip = ipaddress.ip_address(server)
    except ValueError:
        return False
    return any(ip in net for net in _CDN_NETWORKS)


def filter_fake_speeds(
    proxies: list[dict[str, Any]],
    max_plausible_mbps: float = 500.0,
    exclude_all_cf: bool = False,
) -> list[dict[str, Any]]:
    """Убирает CDN-прокси с нереально высокой скоростью.
    exclude_all_cf=True (режим B): убираем ВСЕ CF-IP независимо от скорости.
    """
    result: list[dict[str, Any]] = []
    removed_cf_ip = 0
    removed_cf_domain = 0
    removed_cf_all = 0
    for p in proxies:
        server = str(p.get("server") or "")
        speed = float(p.get("_speed_mbps", 0) or 0)
        is_cf_ip = _is_cdn_ip(server)
        if exclude_all_cf and is_cf_ip:
            removed_cf_all += 1
            continue
        if speed <= max_plausible_mbps:
            result.append(p)
            continue
        if is_cf_ip:
            removed_cf_ip += 1
            continue
        try:
            ipaddress.ip_address(server)
            result.append(p)
        except ValueError:
            removed_cf_domain += 1
            continue
    if removed_cf_all:
        logger.info(
            f"CDN-фильтр: режим no-CF — убрано {removed_cf_all} CF-IP серверов"
        )
    if removed_cf_ip or removed_cf_domain:
        logger.info(
            f"CDN-фильтр: убрано {removed_cf_ip + removed_cf_domain} серверов "
            f"(CF-IP: {removed_cf_ip}, домены с >{max_plausible_mbps:g} Mbps: "
            f"{removed_cf_domain})"
        )
    return result