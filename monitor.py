# Мониторинг угроз: логи Suricata + VirusTotal
# запуск: python monitor.py

import ipaddress
import json
import os
import sys
import time
import webbrowser
from datetime import datetime

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
import requests

import dashboard

LOG_FILE = "data/eve.json"
VT_CACHE = "data/vt_cache.json"
OUT = "output"

# пороги
DNS_LIMIT = 50      # dns запросов от одного хоста
ALERTS_LIMIT = 10   # алертов от одного ip

# в консоли windows иначе бывают проблемы с кириллицей
sys.stdout.reconfigure(encoding="utf-8")


def read_env():
    # простенькое чтение .env, чтобы не ставить python-dotenv
    # путь к файлу можно задать через переменную THREAT_MONITOR_ENV
    path = os.environ.get("THREAT_MONITOR_ENV", ".env")
    if os.path.exists(path):
        with open(path, encoding="utf-8-sig") as f:
            for line in f:
                if "=" in line and not line.startswith("#"):
                    k, v = line.strip().split("=", 1)
                    if v:
                        os.environ[k] = v


def is_public(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# ===== 1. сбор данных =====

def load_logs():
    df = pd.read_json(LOG_FILE, lines=True)
    print("Загружено событий из лога Suricata:", len(df))
    print(df["event_type"].value_counts().to_string())
    return df


def vt_check(ips):
    key = os.environ.get("VT_API_KEY")

    # кэш настоящих ответов VT: обновляется при каждом успешном запросе,
    # и если ключа нет (например у проверяющего) - данные берутся из него
    cache = {}
    if os.path.exists(VT_CACHE):
        with open(VT_CACHE, encoding="utf-8") as f:
            cache = json.load(f)

    if key:
        print("\nПроверка IP через VirusTotal API...")
    else:
        print("\nКлюча VT нет, берем сохраненные ответы API из", VT_CACHE)

    res = {}
    for ip in ips:
        attr = None
        src = "cache"
        if key:
            try:
                r = requests.get("https://www.virustotal.com/api/v3/ip_addresses/" + ip,
                                 headers={"x-apikey": key}, timeout=15)
                if r.status_code == 200:
                    attr = r.json()["data"]["attributes"]
                    src = "api"
                    # весь ответ огромный, сохраняю только нужные поля
                    cache[ip] = {
                        "saved": datetime.now().strftime("%Y-%m-%d %H:%M"),
                        "attributes": {k: attr.get(k) for k in
                                       ["last_analysis_stats", "reputation", "country", "as_owner"]},
                    }
                else:
                    print("  VT вернул", r.status_code, "для", ip)
            except requests.RequestException as e:
                print("  ошибка запроса к VT:", e)
            time.sleep(15)  # на бесплатном ключе 4 запроса в минуту
        if attr is None and ip in cache:
            attr = cache[ip]["attributes"]
        if attr is None:
            print("  нет данных по", ip)
            continue

        stats = attr["last_analysis_stats"]
        res[ip] = {
            "malicious": stats["malicious"],
            "suspicious": stats["suspicious"],
            "engines": sum(stats.values()),
            "reputation": attr.get("reputation", 0),
            "country": attr.get("country") or "?",
            "as_owner": attr.get("as_owner") or "",
            "source": src,
            "checked": cache.get(ip, {}).get("saved", ""),
        }
        print(f"  {ip:16} malicious={stats['malicious']}  reputation={attr.get('reputation', 0)}  ({src})")

    with open(VT_CACHE, "w", encoding="utf-8") as f:
        json.dump(cache, f, ensure_ascii=False, indent=2)
    return res


# ===== 2. анализ =====

def get_alerts(df):
    alerts = df[df["event_type"] == "alert"].copy()
    alerts["signature"] = alerts["alert"].apply(lambda a: a["signature"])
    alerts["severity"] = alerts["alert"].apply(lambda a: a["severity"])

    stat = alerts.groupby("src_ip").agg(count=("signature", "count"), severity=("severity", "min"))
    stat["signatures"] = alerts.groupby("src_ip")["signature"].unique().apply(list)
    return stat.sort_values("count", ascending=False)


def get_dns(df):
    dns = df[df["event_type"] == "dns"].copy()
    dns["domain"] = dns["dns"].apply(lambda d: d["rrname"])
    stat = dns.groupby("src_ip").agg(queries=("domain", "count"), domains=("domain", "nunique"))
    return stat.sort_values("queries", ascending=False)


def risk_score(vt_mal, attack, events, limit):
    # оценка риска 0..100, три фактора:
    #   VT     (вес 0.4) - сколько антивирусов считают ip вредоносным, 15 и больше = максимум
    #   атака  (вес 0.3) - насколько опасны события (критичность алерта или доля уникальных доменов для dns), 0..1
    #   частота (вес 0.3) - сколько событий от источника, двойной порог = максимум
    vt_part = min(vt_mal / 15, 1)
    freq_part = min(events / (2 * limit), 1)
    return round(100 * (0.4 * vt_part + 0.3 * attack + 0.3 * freq_part))


def risk_level(score):
    if score >= 75:
        return "критический"
    if score >= 50:
        return "высокий"
    if score >= 25:
        return "средний"
    return "низкий"


# что делаем при каждом уровне
ACTIONS = {"критический": "block", "высокий": "notify", "средний": "warn", "низкий": "log"}
SEV_WEIGHT = {1: 1.0, 2: 0.66, 3: 0.33}   # severity suricata -> 0..1


def find_threats(alerts, dns, vt):
    threats = []

    # сопоставление: ip из логов suricata ищем в результатах VirusTotal
    # кандидаты - все ip с алертами ids и все ip, на которые есть хоть один детект в VT
    candidates = set(alerts.index) | {ip for ip in vt if vt[ip]["malicious"] > 0}
    for ip in candidates:
        why = []
        sources = []
        cnt, sev = 0, None
        if ip in alerts.index:
            sources.append("suricata")
            cnt = int(alerts.loc[ip, "count"])
            sev = int(alerts.loc[ip, "severity"])
            why.append(f"{cnt} алертов IDS: " + ", ".join(alerts.loc[ip, "signatures"]))
            if sev == 1:
                why.append("критичность 1 (высокая)")
            if cnt >= ALERTS_LIMIT:
                why.append("много алертов")
        mal = vt.get(ip, {}).get("malicious", 0)
        if ip in vt:
            sources.append("virustotal")
            if mal > 0:
                why.append(f"VirusTotal: {mal} детектов")

        score = risk_score(mal, SEV_WEIGHT.get(sev, 0), cnt, ALERTS_LIMIT)
        level = risk_level(score)
        threats.append({"ip": ip, "type": "внешняя атака" if cnt else "плохая репутация",
                        "alerts": cnt, "severity": sev, "vt_malicious": mal,
                        "risk_score": score, "risk_level": level, "sources": "+".join(sources),
                        "reason": "; ".join(why), "action": ACTIONS[level]})

    # внутренние хосты которые долбят dns (похоже на dga / туннель)
    # VT для внутренних адресов не применим, вместо критичности - доля уникальных доменов
    for host, row in dns.iterrows():
        if row["queries"] >= DNS_LIMIT:
            unique = row["domains"] / row["queries"]
            score = risk_score(0, unique, row["queries"], DNS_LIMIT)
            level = risk_level(score)
            threats.append({"ip": host, "type": "подозрительный DNS", "alerts": 0, "severity": None,
                            "vt_malicious": None, "risk_score": score, "risk_level": level,
                            "sources": "suricata",
                            "reason": f"{row['queries']} запросов, {row['domains']} разных доменов",
                            "action": ACTIONS[level]})

    threats.sort(key=lambda t: -t["risk_score"])
    return threats


# ===== 3. реагирование =====

def log_incident(text):
    with open(OUT + "/incidents.log", "a", encoding="utf-8") as f:
        f.write(datetime.now().strftime("%Y-%m-%d %H:%M:%S") + " " + text + "\n")


def block(ip):
    # по-настоящему ничего не блокируем, только пишем в список
    path = OUT + "/blocklist.txt"
    old = open(path).read().split() if os.path.exists(path) else []
    if ip in old:
        print("   уже заблокирован ранее")
        return
    with open(path, "a") as f:
        f.write(ip + "\n")
    print(f'   >>> netsh advfirewall firewall add rule name="block {ip}" dir=in action=block remoteip={ip}')
    print("   (имитация) ip добавлен в blocklist.txt")


def telegram(text):
    token = os.environ.get("TG_BOT_TOKEN")
    chat = os.environ.get("TG_CHAT_ID")
    if not token or not chat:
        print("Telegram не настроен, пропускаю")
        return
    try:
        requests.post(f"https://api.telegram.org/bot{token}/sendMessage",
                      data={"chat_id": chat, "text": text}, timeout=10)
        print("Отправил уведомление в Telegram")
    except requests.RequestException as e:
        print("Не получилось отправить в Telegram:", e)


def react(threats, notify=True):
    # реакция зависит от уровня риска:
    #   критический - блокировка (имитация) + уведомление
    #   высокий     - только уведомление
    #   средний     - предупреждение в консоли
    #   низкий      - только запись в журнал
    # в журнал пишется всё
    print(f"\nНайдено угроз: {len(threats)}\n")
    to_notify = []
    low = 0
    for t in threats:
        tag = f"{t['risk_level'].upper()} {t['risk_score']}"
        log_incident(f"[{tag}] {t['action'].upper()} {t['ip']} {t['type']}: {t['reason']}")
        if t["action"] == "log":
            low += 1
            continue

        print(f"[{tag}] {t['ip']} ({t['type']})")
        print("   " + t["reason"])
        if t["action"] == "block":
            block(t["ip"])
        if t["action"] in ("block", "notify"):
            to_notify.append(t)
            print("   -> уведомление")
    if low:
        print(f"Угроз с низким риском: {low}, только записаны в журнал")

    print()
    if notify and to_notify:  # из бота не шлем, он сам отправит подробный отчет
        lines = [f"Threat Monitor: угроз с высоким и критическим риском - {len(to_notify)}"]
        for t in to_notify:
            act = "заблокирован" if t["action"] == "block" else "проверить"
            lines.append(f"{t['ip']} - {t['risk_level']} ({t['risk_score']}), {act}")
        telegram("\n".join(lines))


# ===== 4. отчет и график =====

def save_report(df, threats, vt):
    report = {
        "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "events_in_log": len(df),
        "checked_in_vt": len(vt),
        "threats_count": len(threats),
        "blocked": len([t for t in threats if t["action"] == "block"]),
        "risk_levels": {lvl: len([t for t in threats if t["risk_level"] == lvl]) for lvl in ACTIONS},
        "threats": threats,
        "virustotal": vt,
    }
    with open(OUT + "/report.json", "w", encoding="utf-8") as f:
        json.dump(report, f, ensure_ascii=False, indent=2)

    # utf-8-sig чтобы excel нормально открывал русский
    table = pd.DataFrame(threats).astype({"severity": "Int64", "vt_malicious": "Int64"})  # иначе 3.0 вместо 3
    table.to_csv(OUT + "/report.csv", index=False, encoding="utf-8-sig")
    print("Отчет сохранен: output/report.json, output/report.csv")


def make_chart(df, threats):
    ev = df[df["event_type"].isin(["alert", "dns"])]
    top = ev["src_ip"].value_counts().head(5)
    bad = [t["ip"] for t in threats]
    colors = ["tab:red" if ip in bad else "tab:blue" for ip in top.index]

    plt.figure(figsize=(12, 5))
    bars = plt.bar(top.index, top.values, color=colors)
    plt.bar_label(bars)
    plt.title("Топ-5 IP по количеству событий (alert + dns)")
    plt.xlabel("IP")
    plt.ylabel("событий")
    plt.xticks(rotation=15)
    # легенда вручную, чтобы было понятно что значат цвета
    plt.legend(handles=[plt.Rectangle((0, 0), 1, 1, color="tab:red"),
                        plt.Rectangle((0, 0), 1, 1, color="tab:blue")],
               labels=["угроза", "норм"])
    plt.tight_layout()
    plt.savefig(OUT + "/top_ips.png", dpi=130)
    plt.close()
    print("График сохранен: output/top_ips.png")


LEVEL_COLORS = {"критический": "#7f1d1d", "высокий": "#dc2626", "средний": "#f59e0b", "низкий": "#16a34a"}


def make_risk_chart(threats):
    # сколько угроз на каждом уровне риска (порядок от низкого к критическому)
    levels = ["низкий", "средний", "высокий", "критический"]
    counts = [len([t for t in threats if t["risk_level"] == lvl]) for lvl in levels]

    plt.figure(figsize=(12, 5))
    bars = plt.bar(levels, counts, color=[LEVEL_COLORS[l] for l in levels])
    plt.bar_label(bars)
    plt.title("Распределение угроз по уровням риска")
    plt.ylabel("угроз")
    plt.yticks(range(0, max(counts) + 2))
    plt.tight_layout()
    plt.savefig(OUT + "/risk_levels.png", dpi=130)
    plt.close()
    print("График сохранен: output/risk_levels.png")


def run(notify=True):
    # весь анализ целиком, вызывается из main() и из бота (bot.py)
    read_env()
    os.makedirs(OUT, exist_ok=True)

    print("--- Сбор данных ---")
    df = load_logs()
    ips = set(df["src_ip"]) | set(df["dest_ip"])
    ips = sorted(ip for ip in ips if is_public(ip))
    vt = vt_check(ips)

    print("\n--- Анализ ---")
    alerts = get_alerts(df)
    dns = get_dns(df)
    print("Алерты по IP:")
    print(alerts[["count", "severity"]])
    print("\nDNS по хостам:")
    print(dns)
    threats = find_threats(alerts, dns, vt)

    print("\n--- Реагирование ---")
    react(threats, notify)

    print("\n--- Отчет ---")
    save_report(df, threats, vt)
    make_chart(df, threats)
    make_risk_chart(threats)

    # красивый отчет в браузере (dashboard.py)
    page = dashboard.build(df, alerts, dns, threats, vt, DNS_LIMIT)
    print("Дашборд:", page)
    return {"events": len(df), "alerts": int(alerts["count"].sum()), "threats": threats, "vt": vt}


def main():
    run()
    if "--no-browser" not in sys.argv:
        webbrowser.open(os.path.abspath(OUT + "/report.html"))


if __name__ == "__main__":
    main()
