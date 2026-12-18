import asyncio
import time
from typing import Any

import aiohttp
from loguru import logger

from core.singbox import run_batch_test


async def _measure_one(
    proxy: dict[str, Any],
    http_port: int,
    session: aiohttp.ClientSession,
    test_url: str,
    timeout: float,
    min_bytes: int,
    peak_window_sec: float,
    warmup_bytes: int = 0,
    warmup_sec: float = 0.0,
    skip_slow_start_check: bool = False,
) -> dict[str, Any]:
    if proxy.get("_batch_error"):
        return {"mbps": 0.0, "error": proxy["_batch_error"], "bytes": 0}

    proxy_url = f"http://127.0.0.1:{http_port}"
    total = 0
    measured = 0
    err = None
    peak_rates: list[float] = []

    try:
        req_timeout = aiohttp.ClientTimeout(
            total=timeout, sock_connect=5, sock_read=timeout
        )
        headers = {"Range": "bytes=0-5000000"}
        start_req_time = time.perf_counter()
        slow_start_detected = False

        # Прогрев: первые warmup_bytes / warmup_sec не идут в замер.
        # Для цепей это TCP slow-start через два хопа.
        warmup_done = warmup_bytes <= 0 and warmup_sec <= 0
        window_start = start_req_time
        window_bytes = 0

        async with session.get(
            test_url, proxy=proxy_url, timeout=req_timeout, headers=headers
        ) as resp:
            if resp.status >= 400 and resp.status != 206:
                raise RuntimeError(f"http {resp.status}")

            async for chunk in resp.content.iter_chunked(16384):
                total += len(chunk)
                elapsed = time.perf_counter() - start_req_time

                # Двухступенчатая проверка старта.
                # Для цепей (skip_slow_start_check=True) пропускаем:
                # 2 хопа объективно замедляют TCP slow-start, и 5 с на 200 КБ
                # недостаточно. Вместо этого полагаемся на timeout и min_bytes.
                if not skip_slow_start_check:
                    if total < 50_000:
                        if elapsed > 2.0 and not slow_start_detected:
                            slow_start_detected = True
                    elif total < 200_000:
                        if slow_start_detected and elapsed > 5.0:
                            raise RuntimeError("slow_first_200kb")

                if not warmup_done:
                    if (
                        (warmup_bytes > 0 and total >= warmup_bytes)
                        or (warmup_sec > 0 and elapsed >= warmup_sec)
                    ):
                        warmup_done = True
                        window_start = time.perf_counter()
                        window_bytes = 0
                    continue

                measured += len(chunk)
                window_bytes += len(chunk)
                now = time.perf_counter()
                dt = now - window_start
                if dt >= peak_window_sec and window_bytes > 0:
                    peak_rates.append(window_bytes * 8 / dt / 1_000_000)
                    window_start = now
                    window_bytes = 0

            now = time.perf_counter()
            dt = now - window_start
            if warmup_done and window_bytes > 0 and dt > 0.05:
                peak_rates.append(window_bytes * 8 / dt / 1_000_000)

    except asyncio.TimeoutError:
        err = "timeout"
    except Exception as e:
        err = str(e) or type(e).__name__

    if measured < min_bytes or not peak_rates:
        return {"mbps": 0.0, "error": err or "too_slow", "bytes": total}

    peak_rates.sort(reverse=True)
    top_n = peak_rates[:3] if len(peak_rates) >= 3 else peak_rates
    mbps = sum(top_n) / len(top_n)
    return {"mbps": round(mbps, 2), "error": None, "bytes": total}


async def speed_test_all(
    proxies: list[dict[str, Any]],
    test_urls: list[str] | str,
    timeout: float = 20.0,
    concurrent: int = 4,
    retest_count: int = 1,
    retest_pause_seconds: float = 0.0,
    min_bytes: int = 300_000,
    peak_window_sec: float = 0.5,
    warmup_bytes: int = 0,
    warmup_sec: float = 0.0,
    skip_slow_start_check: bool = False,
) -> list[dict[str, Any]]:
    if not proxies:
        return []
    if isinstance(test_urls, str):
        test_urls = [test_urls]

    # Перемешиваем очередь: серверы одного хостера не идут подряд.
    import random
    proxies = list(proxies)
    random.shuffle(proxies)

    logger.info(
        f"Speed-test: {len(proxies)} серверов, батчами по {concurrent}, "
        f"retest={retest_count}, urls={len(test_urls)}, "
        f"warmup_bytes={warmup_bytes}"
    )

    async def _tester_bound(proxy, http_port, session):
        if proxy.get("_batch_error"):
            proxy["_speed_mbps"] = 0.0
            proxy["_speed_error"] = proxy["_batch_error"]
            return proxy

        best_mbps = 0.0
        best_err = None
        best_bytes = 0

        for attempt in range(max(1, retest_count)):
            if attempt > 0 and retest_pause_seconds > 0:
                await asyncio.sleep(retest_pause_seconds)
            url = test_urls[attempt % len(test_urls)]
            r = await _measure_one(
                proxy, http_port, session, url, timeout,
                min_bytes, peak_window_sec,
                warmup_bytes=warmup_bytes,
                warmup_sec=warmup_sec,
                skip_slow_start_check=skip_slow_start_check,
            )
            if r["mbps"] > best_mbps:
                best_mbps = r["mbps"]
            if r["error"] and not best_err:
                best_err = r["error"]
            best_bytes = max(best_bytes, r["bytes"])
            if best_mbps > 0:
                break

        proxy["_speed_mbps"] = best_mbps
        proxy["_speed_error"] = None if best_mbps > 0 else (best_err or "too_slow")
        proxy["_downloaded_bytes"] = best_bytes

        name = (proxy.get("name") or "?")[:45]
        if best_mbps > 0:
            logger.info(
                f"{best_mbps:>7.2f} Mbps  ({best_bytes//1024} KB)  {name}"
            )
        else:
            logger.info(
                f"  0.00 Mbps ({(best_bytes/1024):.0f} KB) "
                f"[{proxy['_speed_error']}]  {name}"
            )
        return proxy

    results = await run_batch_test(
        proxies, tester_fn=_tester_bound, batch_size=concurrent
    )
    for p in results:
        if "_speed_mbps" not in p:
            p["_speed_mbps"] = 0.0
            p["_speed_error"] = p.get("_batch_error", "unknown")

    logger.info("Speed-test завершён")
    return results


def get_speed_concurrent(cfg: dict[str, Any], is_github: bool) -> int:
    st = cfg.get("speed_test", {}) or {}
    if is_github:
        return int(st.get("concurrent_github", 8))
    return int(st.get("concurrent_pc", 4))