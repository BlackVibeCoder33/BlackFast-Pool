"""Hold-тест: проверяет, ДЕРЖИТ ли сервер соединение, а не только отвечает.

Обычный service-check живёт 5-10 секунд: сервер может ответить на короткие
запросы и умереть через минуту (ТСПУ режет established-сессию, бесплатный
тариф упирается в лимит). Здесь туннель живёт duration_sec, и каждые
probe_interval_sec через тот же локальный порт идёт лёгкий запрос.
В конце — повторный полный прогон всех сервисов через тот же туннель.

Технически: один процесс sing-box на группу серверов (N outbound +
N http-inbound, роутинг по inbound-тегу), а не N процессов. Поэтому
50 серверов холдятся за те же 3 минуты, что и один.
"""

import asyncio
import time
from typing import Any

import aiohttp
from loguru import logger

from core.paths import base_dir
from core.service_check import _run_services
from core.singbox import (
    HOLD_PROXY_BASE,
    _start_singbox_process,
    _stop_singbox_process,
    build_multi_config,
    write_config,
)


async def _probe(
    session: aiohttp.ClientSession,
    proxy_url: str,
    url: str,
    timeout: float,
) -> tuple[bool, str]:
    """Один лёгкий запрос через уже открытый туннель.
    Возвращает (ok, причина): причина отличает «туннель мёртв»
    от «локальный порт не отвечает».
    """
    try:
        t = aiohttp.ClientTimeout(total=timeout, sock_connect=timeout)
        async with session.get(url, proxy=proxy_url, timeout=t) as resp:
            await resp.read()
            if resp.status < 400:
                return True, ""
            return False, f"http_{resp.status}"
    except asyncio.TimeoutError:
        return False, "timeout"
    except Exception as e:
        return False, type(e).__name__


async def _hold_group(
    proxies: list[dict[str, Any]],
    services: dict[str, Any],
    base_port: int,
    duration: float,
    interval: float,
    probe_timeout: float,
    probe_url: str,
    svc_timeout: float,
    min_ok_ratio: float,
    max_gap_sec: float,
) -> None:
    """Холдит одну группу серверов в одном процессе sing-box."""
    built = build_multi_config(proxies, base_port)
    if built is None:
        for p in proxies:
            p["_hold_ok"] = False
            p["_hold_error"] = "unsupported"
        return

    cfg, mapping = built
    cfg_path = base_dir() / "out" / f"singbox_hold_{base_port}.json"
    write_config(cfg, cfg_path)
    proc = await _start_singbox_process(cfg_path, mapping[0][1])
    if proc is None:
        for p in proxies:
            p["_hold_ok"] = False
            p["_hold_error"] = "singbox_start_failed"
        try:
            cfg_path.unlink()
        except Exception:
            pass
        return

    rounds = max(1, int(duration // interval))
    ok_counts = [0] * len(mapping)
    fail_streaks = [0] * len(mapping)
    max_streaks = [0] * len(mapping)
    first_errors = [""] * len(mapping)

    try:
        connector = aiohttp.TCPConnector(limit=0, ttl_dns_cache=300)
        async with aiohttp.ClientSession(connector=connector) as session:
            for _ in range(rounds):
                round_start = time.perf_counter()
                await asyncio.sleep(interval)

                async def _one(idx: int, port: int) -> bool:
                    return await _probe(
                        session,
                        f"http://127.0.0.1:{port}",
                        probe_url,
                        probe_timeout,
                    )

                results = await asyncio.gather(
                    *[_one(i, port) for i, (_, port) in enumerate(mapping)],
                    return_exceptions=True,
                )
                for i, r in enumerate(results):
                    if isinstance(r, tuple) and r[0]:
                        ok_counts[i] += 1
                        fail_streaks[i] = 0
                    else:
                        if isinstance(r, tuple):
                            reason = r[1] or "fail"
                        else:
                            reason = type(r).__name__
                        if not first_errors[i]:
                            first_errors[i] = reason
                        fail_streaks[i] += 1
                        if fail_streaks[i] > max_streaks[i]:
                            max_streaks[i] = fail_streaks[i]
                spent = time.perf_counter() - round_start
                if spent < interval:
                    await asyncio.sleep(interval - spent)

            # Финальный полный сервис-чек через ТОТ ЖЕ живой туннель.
            async def _svc(port: int) -> dict[str, Any]:
                return await _run_services(
                    session,
                    f"http://127.0.0.1:{port}",
                    services,
                    svc_timeout,
                )

            svc_results = await asyncio.gather(
                *[_svc(port) for _, port in mapping],
                return_exceptions=True,
            )
    finally:
        await _stop_singbox_process(proc)
        try:
            cfg_path.unlink()
        except Exception:
            pass

    for i, (p, _port) in enumerate(mapping):
        ratio = ok_counts[i] / rounds if rounds else 0.0
        gap = max_streaks[i] * interval
        svc = svc_results[i] if i < len(svc_results) else None
        if isinstance(svc, dict):
            svc_end = sum(1 for v in svc.values() if v.get("ok"))
            p["_hold_services_end"] = svc
        else:
            svc_end = 0
        p["_hold_ratio"] = round(ratio, 3)
        p["_hold_probes_ok"] = ok_counts[i]
        p["_hold_probes_total"] = rounds
        p["_hold_gap_sec"] = round(gap, 1)
        p["_hold_svc_end"] = svc_end
        p["_hold_ok"] = (
            ratio >= min_ok_ratio and gap <= max_gap_sec and svc_end >= 1
        )
        p["_hold_error"] = None if p["_hold_ok"] else "hold_failed"
        flag = "OK  " if p["_hold_ok"] else "FAIL"
        name = (p.get("name") or "?")[:40]
        err = first_errors[i]
        p["_hold_first_error"] = err
        logger.info(
            f"[hold] {flag} {ok_counts[i]}/{rounds} "
            f"gap={gap:.0f}s svc={svc_end} err={err or '-'}  {name}"
        )

    for p in proxies:
        p.setdefault("_hold_ok", False)
        p.setdefault("_hold_error", "not_in_config")


async def hold_test_all(
    proxies: list[dict[str, Any]],
    services: dict[str, Any],
    hcfg: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Холдит все переданные серверы группами. Ставит _hold_* метрики in-place."""
    if not proxies:
        return proxies
    hcfg = hcfg or {}
    duration = float(hcfg.get("duration_sec", 180))
    interval = float(hcfg.get("probe_interval_sec", 15))
    probe_timeout = float(hcfg.get("probe_timeout_sec", 5))
    group_size = max(1, int(hcfg.get("group_size", 50)))
    concurrent_groups = max(1, int(hcfg.get("concurrent_groups", 2)))
    min_ok_ratio = float(hcfg.get("min_ok_ratio", 0.8))
    max_gap_sec = float(hcfg.get("max_gap_sec", 45))
    svc_timeout = float(hcfg.get("service_timeout_sec", 6))
    probe_url = str(
        hcfg.get("probe_url", "https://www.youtube.com/generate_204")
    )

    groups = [
        proxies[i:i + group_size]
        for i in range(0, len(proxies), group_size)
    ]
    logger.info(
        f"Hold-тест: {len(proxies)} серверов, {len(groups)} групп по "
        f"{group_size}, {concurrent_groups} групп параллельно, "
        f"{duration:.0f}s удержание, проба каждые {interval:.0f}s"
    )
    sem = asyncio.Semaphore(concurrent_groups)

    async def _run(idx: int, group: list[dict[str, Any]]) -> None:
        async with sem:
            base_port = HOLD_PROXY_BASE + idx * group_size
            try:
                await _hold_group(
                    group, services, base_port, duration, interval,
                    probe_timeout, probe_url, svc_timeout,
                    min_ok_ratio, max_gap_sec,
                )
            except Exception as e:
                logger.warning(f"[hold] группа {idx} упала: {e}")
                for p in group:
                    p.setdefault("_hold_ok", False)
                    p.setdefault("_hold_error", type(e).__name__)

    await asyncio.gather(*[_run(i, g) for i, g in enumerate(groups)])

    ok = sum(1 for p in proxies if p.get("_hold_ok"))
    from collections import Counter
    by_type: Counter = Counter()
    tested_by_type: Counter = Counter()
    for p in proxies:
        t = str(p.get("type") or "?")
        tested_by_type[t] += 1
        if p.get("_hold_ok"):
            by_type[t] += 1
    logger.info(
        f"[hold] итог: {ok}/{len(proxies)} держали соединение "
        f"{duration:.0f}s; OK по типам: {dict(by_type)}; "
        f"тестировано по типам: {dict(tested_by_type)}"
    )
    return proxies