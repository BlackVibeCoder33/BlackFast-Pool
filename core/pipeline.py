# core/pipeline.py
import json
import time
from dataclasses import dataclass, field
from typing import Any

from loguru import logger

from core.paths import base_dir
from core.builder import build_subscription
from core.hiddify_builder import build_hiddify_subscription
from core.fetcher import (
    expand_representatives,
    fetch_all,
    group_by_server_port,
)
from core.filter_rank import (
    build_profiles,
    ensure_unique_names,
    sort_by_speed,
)
from core.cache import (
    filter_banned,
    load_cache,
    save_cache,
    update_after_run,
    update_service_bans,
)
from core.cdn_filter import filter_fake_speeds
from core.deadlist import filter_dead, load_deadlist, record_results
from core.hold_test import hold_test_all
# Реестр имён больше не используется: нумерация по рангу в текущем прогоне.
from core.filter_rank import apply_brand_names
from core.geoip import lookup_countries
from core.service_check import get_service_concurrent, service_check_all
from core.speed_test import get_speed_concurrent, speed_test_all
from core.tcp_check import tcp_check_all


@dataclass
class PipelineResult:
    """Результат работы пайплайна — удобная структура вместо кортежа."""
    yaml_subscriptions: dict[str, str] = field(default_factory=dict)
    hiddify_subscriptions: dict[str, str] = field(default_factory=dict)
    counts: dict[str, int] = field(default_factory=dict)
    total_fetched: int = 0
    total_tcp_alive: int = 0
    total_speed_passed: int = 0


def _log_compact_metrics(
    checked: list[dict[str, Any]],
    relevant: list[dict[str, Any]],
    speed_results: list[dict[str, Any]],
    proxies_all: list[dict[str, Any]] | None = None,
    alive: list[dict[str, Any]] | None = None,
) -> None:
    """Компактные метрики для analyze_logs.py ([metrics] JSON).
    Только логируется, на фильтрацию не влияет.
    """
    try:
        from collections import Counter
        from core.cdn_filter import _is_cdn_ip

        def _svc_ok(p: dict[str, Any]) -> bool:
            return any(v.get("ok") for v in (p.get("_services") or {}).values())

        def _fast(p: dict[str, Any]) -> bool:
            return float(p.get("_speed_mbps", 0) or 0) > 0

        def _reality(p: dict[str, Any]) -> bool:
            return bool((p.get("reality-opts") or {}).get("public-key"))

        def _cf(p: dict[str, Any]) -> bool:
            return _is_cdn_ip(str(p.get("server") or ""))

        def _agg(key_fn) -> list[dict[str, Any]]:
            tested: Counter = Counter()
            passed: Counter = Counter()
            fast: Counter = Counter()
            for p in checked:
                k = str(key_fn(p))
                tested[k] += 1
                if _svc_ok(p):
                    passed[k] += 1
            for p in speed_results:
                if _fast(p):
                    fast[str(key_fn(p))] += 1
            rows: list[dict[str, Any]] = []
            for k in sorted(
                tested,
                key=lambda x: (-fast.get(x, 0), -passed.get(x, 0), x),
            ):
                t = tested[k]
                s = passed.get(k, 0)
                rows.append(
                    {
                        "key": k,
                        "tested": t,
                        "svc": s,
                        "svc_pct": round(100.0 * s / t, 1) if t else 0.0,
                        "speed": fast.get(k, 0),
                    }
                )
            return rows

        def _flag_rows() -> list[dict[str, Any]]:
            flags = {
                "reality": _reality,
                "no_reality": lambda p: not _reality(p),
                "cf_ip": _cf,
                "non_cf": lambda p: not _cf(p),
                "vmess_cf": lambda p: str(p.get("type") or "") == "vmess" and _cf(p),
                "vmess_noncf": lambda p: str(p.get("type") or "") == "vmess" and not _cf(p),
                "hysteria2": lambda p: str(p.get("type") or "") == "hysteria2",
            }
            rows: list[dict[str, Any]] = []
            for name, pred in flags.items():
                t = sum(1 for p in checked if pred(p))
                if not t:
                    continue
                s = sum(1 for p in checked if pred(p) and _svc_ok(p))
                f = sum(1 for p in speed_results if pred(p) and _fast(p))
                rows.append(
                    {
                        "key": name,
                        "tested": t,
                        "svc": s,
                        "svc_pct": round(100.0 * s / t, 1) if t else 0.0,
                        "speed": f,
                    }
                )
            return rows

        def _survival(items: list[dict[str, Any]]) -> dict[str, Any]:
            return {
                "n": len(items),
                "reality": sum(1 for p in items if _reality(p)),
                "cf_ip": sum(1 for p in items if _cf(p)),
                "types": dict(Counter(str(p.get("type") or "?") for p in items)),
            }

        def _src_counts(
            items: list[dict[str, Any]],
            pred=None,
        ) -> Counter:
            c: Counter = Counter()
            for p in items:
                if pred is None or pred(p):
                    c[str(p.get("_source") or "?")] += 1
            return c

        unique_c = _src_counts(proxies_all or [])
        tcp_c = _src_counts(alive or [])
        tested_c = _src_counts(checked)
        svc_c = _src_counts(checked, _svc_ok)
        speed_c = _src_counts(speed_results, _fast)
        source_names = sorted(
            set(unique_c) | set(tcp_c) | set(tested_c) | set(svc_c) | set(speed_c)
        )
        source_funnel = {
            s: {
                "unique": unique_c.get(s, 0),
                "tcp": tcp_c.get(s, 0),
                "tested": tested_c.get(s, 0),
                "svc": svc_c.get(s, 0),
                "speed": speed_c.get(s, 0),
            }
            for s in source_names
        }

        winners: list[dict[str, Any]] = []
        fast_sorted = sorted(
            [p for p in speed_results if _fast(p)],
            key=lambda p: float(p.get("_speed_mbps", 0) or 0),
            reverse=True,
        )
        for i, p in enumerate(fast_sorted[:150], 1):
            winners.append(
                {
                    "rank": i,
                    "type": str(p.get("type") or "?"),
                    "country": str(p.get("_country_code") or "??").upper(),
                    "source": str(p.get("_source") or "?"),
                    "speed": round(float(p.get("_speed_mbps", 0) or 0), 2),
                    "ping": round(float(p.get("_tcp_ping_ms", 0) or 0), 1),
                    "reality": _reality(p),
                    "cf": _cf(p),
                    "addr": f"{p.get('server') or '?'}:{p.get('port') or '?'}",
                    "name": str(p.get("name") or "")
                    .replace("|", "/")
                    .replace("\n", " ")[:60],
                }
            )

        payload = {
            "survival": {
                "svc-tested": _survival(checked),
                "svc-pass": _survival(relevant),
            },
            "yield": {
                "type": _agg(lambda p: p.get("type") or "?"),
                "source": _agg(lambda p: p.get("_source") or "?"),
                "flag": _flag_rows(),
            },
            "source_funnel": source_funnel,
            "winners": winners,
        }
        logger.info(
            "[metrics] "
            + json.dumps(payload, ensure_ascii=False, separators=(",", ":"))
        )
    except Exception as e:
        logger.warning(f"[metrics] не удалось собрать compact-метрики: {e}")

def _log_survival_breakdown(proxies: list[dict[str, Any]], label: str) -> None:
    """Диагностика выживаемости в условиях блокировок: Reality vs остальные, CF-IP, типы.
    Только логируется ([survival]), на фильтрацию не влияет.
    """
    if not proxies:
        return
    from collections import Counter
    from core.cdn_filter import _is_cdn_ip
    total = len(proxies)
    reality = sum(
        1 for p in proxies if (p.get("reality-opts") or {}).get("public-key")
    )
    cf_ip = sum(1 for p in proxies if _is_cdn_ip(str(p.get("server") or "")))
    types = Counter(str(p.get("type") or "?") for p in proxies)
    logger.info(
        f"[survival] {label}: n={total} reality={reality} "
        f"cf_ip={cf_ip} types={dict(types)}"
    )

def _log_source_yield(
    checked: list[dict[str, Any]],
    speed_results: list[dict[str, Any]],
) -> None:
    """Отдача по источникам: тестировано → прошли сервис → дали скорость.
    Только логируется ([yield]), на фильтрацию не влияет.
    Важно: дедуп отдаёт сервер первому источнику в списке config,
    поэтому поздние источники получают кредит только за уникальные серверы.
    """
    from collections import Counter
    tested: Counter = Counter()
    passed: Counter = Counter()
    fast: Counter = Counter()
    for p in checked:
        src = str(p.get("_source") or "?")
        tested[src] += 1
        svc = p.get("_services") or {}
        if any(v.get("ok") for v in svc.values()):
            passed[src] += 1
    for p in speed_results:
        if float(p.get("_speed_mbps", 0) or 0) > 0:
            fast[str(p.get("_source") or "?")] += 1
    order = sorted(tested, key=lambda s: (-fast.get(s, 0), -passed.get(s, 0), s))
    for src in order:
        t = tested[src]
        svc_n = passed.get(src, 0)
        spd_n = fast.get(src, 0)
        pct = 100.0 * svc_n / t if t else 0.0
        logger.info(
            f"[yield] {src}: tested={t} svc={svc_n} ({pct:.1f}%) speed={spd_n}"
        )
        
async def run_core_pipeline(
    config: dict[str, Any], is_github: bool
) -> PipelineResult:
    logger.info("=" * 60)
    logger.info(f"Pipeline: старт ({'GitHub' if is_github else 'PC'})")
    logger.info("=" * 60)
    t_start = time.time()

    proxies_all = await fetch_all(
        config["subscriptions"],
        exclude_types=config.get("exclude_types", []),
    )
    logger.info(f"[1] После парсинга: {len(proxies_all)}")
    ru_after_parse = sum(1 for p in proxies_all if p.get("_is_russian"))
    logger.info(f"[1] РФ-серверов после парсинга: {ru_after_parse}")

    udp_types = set(config.get("udp_types", ["hysteria2"]))
    tcp_proxies = [p for p in proxies_all if p.get("type") not in udp_types]
    hy2_proxies = [p for p in proxies_all if p.get("type") in udp_types]
    logger.info(
        f"[1.5] Разделение: TCP-протоколов {len(tcp_proxies)}, "
        f"UDP/hy2 {len(hy2_proxies)}"
    )

    tcp_reps, tcp_map = group_by_server_port(tcp_proxies)
    logger.info(f"[1.5] TCP уникальных (server, port): {len(tcp_reps)}")

    tcp_cfg = config.get("tcp_check", {})
    tcp_alive, _ = await tcp_check_all(
        tcp_reps,
        concurrent=tcp_cfg.get("concurrent", 200),
        timeout=float(tcp_cfg.get("timeout_seconds", 3)),
    )

    max_ping = config["thresholds"]["max_ping_ms"]
    tcp_alive = [p for p in tcp_alive if p.get("_tcp_ping_ms", 1e9) <= max_ping]
    logger.info(f"[2] TCP живых и <= {max_ping} мс: {len(tcp_alive)}")

    for p in hy2_proxies:
        p["_tcp_ok"] = True
        p["_tcp_ping_ms"] = 0.0
        p["_tcp_skip"] = True
    logger.info(f"[2] hy2 к service-check: {len(hy2_proxies)}")

    alive = tcp_alive + hy2_proxies
    logger.info(f"[2.5] Всего к service-check: {len(alive)}")
    ru_alive = sum(1 for p in alive if p.get("_is_russian"))
    logger.info(f"[2.5] РФ-серверов к service-check: {ru_alive}")

    st = config.get("speed_test", {})
    scfg = config.get("service_check", {})
    svc_concurrent = get_service_concurrent(config, is_github)
    spd_concurrent = get_speed_concurrent(config, is_github)

    cache_cfg = config.get("cache", {}) or {}
    cache_enabled = bool(cache_cfg.get("enabled", False))
    cache_path = base_dir() / cache_cfg.get("cache_file", "out/cache.json")
    cache_data = load_cache(cache_path) if cache_enabled else {"servers": {}}

    if cache_enabled:
        logger.info(
            f"[cache] path={cache_path.resolve()} "
            f"servers={len(cache_data.get('servers', {}))}"
        )
        alive_before = len(alive)
        ban_hours = float(
            (cache_cfg.get("service_ban", {}) or {}).get(
                "ban_duration_hours",
                cache_cfg.get("ban_duration_hours", 48),
            )
        )
        alive = filter_banned(alive, cache_data, ban_hours)
        logger.info(f"[cache] alive: {alive_before} → {len(alive)}")

    # CF-IP отсекаем ДО service-check: по замерам они почти не дают
    # реальной скорости. Экономит время на этапе сервисов.
    cdn_pre_cfg = config.get("cdn_filter", {}) or {}
    if bool(cdn_pre_cfg.get("exclude_all_cf", False)):
        from core.cdn_filter import _is_cdn_ip

        alive_before_cf = len(alive)
        alive = [
            p for p in alive
            if not _is_cdn_ip(str(p.get("server") or ""))
        ]
        removed_pre = alive_before_cf - len(alive)
        logger.info(
            f"[cdn-pre] убрано {removed_pre} CF-IP до service-check "
            f"(осталось {len(alive)})"
        )

    # Статический список мёртвых узлов (разовая калибровка, лежит в репо).
    dl_cfg = config.get("deadlist", {}) or {}
    if bool(dl_cfg.get("enabled", False)):
        dead_path = base_dir() / str(dl_cfg.get("file", "dead_nodes.json"))
        alive = filter_dead(alive, load_deadlist(dead_path))

    checked = await service_check_all(
        alive,
        config["services"],
        concurrent=svc_concurrent,
        scfg=scfg,
    )

    def _has_any_service(p: dict[str, Any]) -> bool:
        svc = p.get("_services", {})
        return any(v.get("ok") for v in svc.values())

    relevant = [p for p in checked if _has_any_service(p)]
    logger.info(f"[2.5] Прошли хотя бы один сервис: {len(relevant)} из {len(checked)}")

    hy2_checked = sum(1 for p in checked if p.get("type") in udp_types)
    hy2_relevant = sum(1 for p in relevant if p.get("type") in udp_types)
    logger.info(f"[2.5] hy2 прошли service-check: {hy2_relevant} из {hy2_checked}")

    ru_after_service = sum(1 for p in relevant if p.get("_is_russian"))
    logger.info(f"[2.5] РФ-серверов прошли service-check: {ru_after_service}")

    # GeoIP по всем протестированным: RU-входы для каскада ищем среди
    # всех живых, а не только среди прошедших скорость. Объекты те же,
    # поэтому страны доедут и до speed_results.
    await lookup_countries(checked)

    # ДИАГНОСТИКА: кто выживает в условиях блокировок (Reality vs остальные, CF-IP, типы).
    _log_survival_breakdown(checked, "svc-tested")
    _log_survival_breakdown(relevant, "svc-pass")

    test_urls = st.get("test_urls")
    if not test_urls:
        test_urls = [
            st.get("test_url", "https://speed.cloudflare.com/__down?bytes=2000000")
        ]

    timeout = float(st.get("timeout_seconds", 20))
    retest = int(st.get("retest_count", 2))
    retest_pause = float(st.get("retest_pause_seconds", 0))
    min_bytes = int(st.get("min_measure_bytes", 300000))
    peak_win = float(st.get("peak_window_seconds", 0.5))

    speed_results = await speed_test_all(
        relevant,
        test_urls=test_urls,
        timeout=timeout,
        concurrent=spd_concurrent,
        retest_count=retest,
        retest_pause_seconds=retest_pause,
        min_bytes=min_bytes,
        peak_window_sec=peak_win,
    )

    # Отсеиваем CDN-прокси. exclude_all_cf — режим «без Cloudflare».
    cdn_cfg = config.get("cdn_filter", {}) or {}
    speed_results = filter_fake_speeds(
        speed_results,
        exclude_all_cf=bool(cdn_cfg.get("exclude_all_cf", False)),
    )

    # GeoIP уже выполнен на checked выше — страны проставлены.
    geo_filled = sum(1 for p in speed_results if p.get("_country_code"))
    if speed_results and geo_filled == 0:
        logger.warning(
            f"[geoip] FAIL: ни один из {len(speed_results)} серверов "
            f"не получил страну. Проверь ip-api.com доступность "
            f"(возможно блокируется провайдером)."
        )
    elif speed_results and geo_filled < len(speed_results) * 0.5:
        logger.warning(
            f"[geoip] PARTIAL: {geo_filled}/{len(speed_results)} серверов "
            f"получили страну (<50%)."
        )

    ru_after_speed = sum(1 for p in speed_results if p.get("_is_russian"))
    logger.info(f"[3] РФ-серверов после speed-test: {ru_after_speed}")

    _log_compact_metrics(
        checked,
        relevant,
        speed_results,
        proxies_all=proxies_all,
        alive=alive,
    )
    _log_source_yield(checked, speed_results)

    # История проверок копится только локально — для разовой калибровки.
    dl_cfg = config.get("deadlist", {}) or {}
    if not is_github and bool(dl_cfg.get("record_history", False)):
        hist_path = base_dir() / str(
            dl_cfg.get("history_file", "out/probe_history.json")
        )
        record_results(checked, hist_path)

    if speed_results:
        from collections import Counter as _Counter

        proto_stats = _Counter(str(p.get("type") or "?") for p in speed_results)
        country_stats = _Counter(
            (str(p.get("_country_code") or "??")).upper() for p in speed_results
        )
        src_stats = _Counter(str(p.get("_source") or "?") for p in speed_results)

        speeds_sorted = sorted(
            float(p.get("_speed_mbps", 0) or 0) for p in speed_results
        )
        if speeds_sorted:
            n = len(speeds_sorted)

            def _pct(arr: list[float], q: float) -> float:
                idx = max(0, min(n - 1, int(round((n - 1) * q))))
                return round(arr[idx], 2)

            logger.info(
                f"[stats] speed percentiles: "
                f"p10={_pct(speeds_sorted, 0.10)} "
                f"p25={_pct(speeds_sorted, 0.25)} "
                f"p50={_pct(speeds_sorted, 0.50)} "
                f"p75={_pct(speeds_sorted, 0.75)} "
                f"p90={_pct(speeds_sorted, 0.90)} "
                f"max={round(speeds_sorted[-1], 2)} "
                f"(n={n})"
            )
        logger.info(f"[stats] protocols: {dict(proto_stats)}")
        logger.info(f"[stats] countries top15: {country_stats.most_common(15)}")
        logger.info(f"[stats] sources top15: {src_stats.most_common(15)}")

    # Бан зарубежных: 3 прогона подряд без сервисов ИЛИ без скорости.
    # Вызывается ПОСЛЕ speed-test — иначе _speed_mbps ещё пустой.
    if cache_enabled:
        cache_data = update_service_bans(checked, cache_data, config)
        save_cache(cache_path, cache_data)
        active_bans = sum(
            1 for v in cache_data.get("servers", {}).values()
            if v.get("banned_until", 0) > time.time()
        )
        logger.info(f"[cache] активные баны: {active_bans}")

    min_speed = config["thresholds"]["min_speed_mbps"]
    limits_cfg = config.get("subscription_limits", {}) or {}
    max_servers = int(limits_cfg.get("max_servers_per_profile", 0))
    fs_cap = int(limits_cfg.get("max_servers_flashscore", 500))
    # Лимит «N на страну» — только для далёких от РФ стран.
    cap_countries = {
        str(c).strip().upper()
        for c in (limits_cfg.get("cap_countries") or ["US"])
        if c
    }
    hold_on = bool((config.get("hold_test") or {}).get("enabled", False))
    default_require_hold = bool(limits_cfg.get("require_hold_default", False)) and hold_on

    all_profiles = config.get("subscription_profiles", [])
    profiles = [p for p in all_profiles if not p.get("is_chain")]
    chain_profiles = [p for p in all_profiles if p.get("is_chain")]
    result = PipelineResult()
    profile_by_path = {p["path"]: p for p in profiles}

    def _limit_countries(
        items: list[dict[str, Any]], prof: dict[str, Any] | None
    ) -> list[dict[str, Any]]:
        """Режет только страны из cap_countries. Остальные не трогает."""
        n = int((prof or {}).get("max_per_country", 0))
        if n <= 0 or not cap_countries:
            return items
        counts: dict[str, int] = {}
        out: list[dict[str, Any]] = []
        for p in items:
            cc = str(p.get("_country_code") or "XX").upper()
            if cc in cap_countries:
                if counts.get(cc, 0) >= n:
                    continue
                counts[cc] = counts.get(cc, 0) + 1
            out.append(p)
        return out

    # HOLD-ТЕСТ: отбираем кандидатов (всех, кто прошёл хоть один профиль)
    # и проверяем, держат ли они соединение. Метрики _hold_* ставятся
    # in-place, поэтому второй проход build_profiles их уже видит.
    hold_cfg = config.get("hold_test", {}) or {}
    if profiles and bool(hold_cfg.get("enabled", False)):
        pre_selections = build_profiles(
            speed_results,
            profiles,
            min_speed,
            max_service_latency_ms=config["thresholds"].get("max_service_latency_ms"),
            thresholds_by_type=config.get("thresholds_by_type", {}),
            verbose=False,
            ignore_hold=True,
            max_servers=0,
            default_require_hold=default_require_hold,
        )
        seen_keys: set[tuple] = set()
        hold_candidates: list[dict[str, Any]] = []
        for path_key, sel in pre_selections.items():
            # Hold дорогой (180 с на группу). Сначала лимит стран,
            # потом топ по скорости — иначе проверим не тех кандидатов.
            cap = fs_cap if "flashscore" in path_key else max_servers
            best = _limit_countries(
                sort_by_speed(sel), profile_by_path.get(path_key)
            )
            best = best[:cap] if cap else best
            for p in best:
                k = (p.get("server"), p.get("port"), p.get("type"))
                if k in seen_keys:
                    continue
                seen_keys.add(k)
                hold_candidates.append(p)
        if hold_candidates:
            await hold_test_all(
                hold_candidates, config["services"], hcfg=hold_cfg
            )
        else:
            logger.info("[hold] кандидатов нет — пропуск")

    naming_cfg = config.get("naming", {}) or {}
    brand_enabled = bool(naming_cfg.get("enabled", False))
    brand_prefix = str(naming_cfg.get("prefix", "BVC33"))

    if brand_enabled:
        logger.info(
            f"[naming] бренд='{brand_prefix}', "
            f"нумерация по рангу скорости внутри страны (без реестра)"
        )

    if profiles:
        selections = build_profiles(
            speed_results,
            profiles,
            min_speed,
            max_service_latency_ms=config["thresholds"].get("max_service_latency_ms"),
            thresholds_by_type=config.get("thresholds_by_type", {}),
            max_servers=0,
            default_require_hold=default_require_hold,
        )

        for profile in profiles:
            path = profile["path"]
            prefix = profile.get("group_prefix", profile["name"])
            selected = selections.get(path, [])
            selected_tcp = [p for p in selected if not p.get("_tcp_skip")]
            selected_hy2 = [p for p in selected if p.get("_tcp_skip")]

            max_fp_variants = int(
                config.get("dedupe", {}).get("max_fp_variants", 3)
            )
            expanded_tcp = expand_representatives(
                selected_tcp, tcp_map, max_fp_variants=max_fp_variants
            )
            base_list = sort_by_speed(list(expanded_tcp) + list(selected_hy2))

            # Лимит только по «далёким» странам (cap_countries).
            # Кэп по количеству идёт ПОСЛЕ — иначе теряем европейские
            # серверы, стоявшие ниже 250-й позиции.
            before_cc = len(base_list)
            base_list = _limit_countries(base_list, profile)
            if len(base_list) < before_cc:
                logger.info(
                    f"[limits] '{path}': лимит "
                    f"{profile.get('max_per_country')}/страну "
                    f"для {sorted(cap_countries)}, "
                    f"отфильтровано {before_cc - len(base_list)}"
                )

            # Кэп по максимальному количеству серверов
            cap = int(
                profile.get("max_servers")
                or (fs_cap if "flashscore" in path else max_servers)
            )
            if cap and len(base_list) > cap:
                logger.info(
                    f"[limits] '{path}': {len(base_list)} → {cap} (кэп)"
                )
                base_list = base_list[:cap]

            if brand_enabled:
                base_list = apply_brand_names(base_list, prefix=brand_prefix)

            final_list = ensure_unique_names(base_list)

            if not final_list:
                logger.warning(f"[profiles] '{path}' пуст — пропуск")
                continue

            should_block_us = bool(profile.get("exclude_geo")) and "chatgpt" not in path

            result.yaml_subscriptions[path] = build_subscription(
                final_list,
                group_prefix=prefix,
                block_us_ca=should_block_us
            )
            result.counts[path] = len(final_list)

            karing_only = bool(profile.get("karing_only", False))
            if karing_only:
                logger.info(f"[hiddify] '{path}': пропущено (karing_only)")
            else:
                hiddify_b64 = build_hiddify_subscription(final_list)
                if hiddify_b64:
                    result.hiddify_subscriptions[path] = hiddify_b64
                    logger.info(f"[hiddify] '{path}': {len(final_list)} записей")

            logger.info(f"[profiles] '{path}': {len(final_list)} записей (уникальных {len(selected)})")

    # Каскад: RU-вход → зарубежный выход. Отдельные подписки, только цепи.
    chain_cfg = config.get("chain", {}) or {}
    if chain_profiles and bool(chain_cfg.get("enabled", False)):
        from core.chain_test import run_chain_stage

        await run_chain_stage(
            config, checked, alive, chain_profiles,
            is_github=is_github, brand_prefix=brand_prefix, result=result,
        )

    # Реестр имён не сохраняется: номера = ранг в текущем прогоне.
    elapsed = time.time() - t_start
    russian_passed = [p for p in speed_results if p.get("_is_russian")]
    logger.info(f"[4] Pipeline завершён за {elapsed:.0f} с. РФ прошли speed-test: {len(russian_passed)}")

    result.total_fetched = len(proxies_all)
    result.total_tcp_alive = len(alive)
    result.total_speed_passed = len(speed_results)
    return result