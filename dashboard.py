# HTML-дашборд по результатам анализа (output/report.html)
# всё в одном файле: стили внутри, картинки вшиты в base64, интернет не нужен

import base64
import html
from datetime import datetime
from string import Template

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd

OUT = "output"


def img64(path):
    with open(path, "rb") as f:
        return "data:image/png;base64," + base64.b64encode(f.read()).decode()


def timeline_chart(df):
    # сколько событий каждого типа было за каждые 10 минут
    d = df.copy()
    # pandas сам парсит timestamp в дату с часовым поясом, пояс убираем
    d["t"] = pd.to_datetime(d["timestamp"].astype(str).str[:19]).dt.floor("10min")
    pivot = d.groupby(["t", "event_type"]).size().unstack(fill_value=0)

    colors = {"alert": "#dc2626", "dns": "#2563eb", "flow": "#9ca3af"}
    plt.figure(figsize=(12, 4.5))
    for col in pivot.columns:
        plt.plot(pivot.index, pivot[col], label=col, color=colors.get(col), linewidth=2)
    plt.title("События по времени (интервал 10 минут)")
    plt.ylabel("событий")
    plt.legend()
    plt.grid(alpha=0.3)
    plt.gcf().autofmt_xdate()
    plt.tight_layout()
    path = OUT + "/timeline.png"
    plt.savefig(path, dpi=130)
    plt.close()
    return path


def sev_badge(sev):
    if sev is None or pd.isna(sev):
        return '<span class="badge gray">—</span>'
    cls = {1: "red", 2: "amber"}.get(int(sev), "gray")
    return f'<span class="badge {cls}">{int(sev)}</span>'


LEVEL_CLS = {"критический": "crit", "высокий": "red", "средний": "amber", "низкий": "green"}
ACTION_TEXT = {"block": "блокировка + уведомление", "notify": "уведомление",
               "warn": "предупреждение", "log": "запись в журнал"}


def threats_rows(threats):
    rows = []
    for t in threats:
        cls = LEVEL_CLS[t["risk_level"]]
        risk = f"""<div class="risk"><b>{t['risk_score']}</b>
          <div class="bar"><div class="{cls}" style="width:{t['risk_score']}%"></div></div></div>
          <span class="badge {cls}">{t['risk_level']}</span>"""
        vt = "—" if t["vt_malicious"] is None else t["vt_malicious"]
        reasons = "<br>".join(html.escape(r) for r in t["reason"].split("; "))
        rows.append(f"""<tr>
          <td class="mono">{t['ip']}</td><td>{risk}</td><td>{t['type']}<div class="small">{t['sources']}</div></td>
          <td class="num">{t['alerts']}</td><td>{sev_badge(t['severity'])}</td><td class="num">{vt}</td>
          <td class="small">{reasons}</td><td class="small">{ACTION_TEXT[t['action']]}</td></tr>""")
    return "\n".join(rows)


def vt_rows(vt):
    rows = []
    # шкала от самого "грязного" ip, иначе 16 из 92 почти не видно
    mx = max([r["malicious"] for r in vt.values()] + [5])
    for ip, r in sorted(vt.items(), key=lambda x: -x[1]["malicious"]):
        total = r.get("engines") or 1
        pct = r["malicious"] / mx * 100
        color = "#dc2626" if r["malicious"] >= 3 else ("#d97706" if r["malicious"] > 0 else "#16a34a")
        rows.append(f"""<tr>
          <td class="mono">{ip}</td><td>{html.escape(str(r['country']))}</td>
          <td class="small">{html.escape(r.get('as_owner', ''))}</td>
          <td><div class="bar"><div style="width:{max(pct, 2):.0f}%;background:{color}"></div></div></td>
          <td class="num">{r['malicious']}/{total}</td><td class="num">{r['reputation']}</td></tr>""")
    return "\n".join(rows)


def dns_rows(dns, limit):
    rows = []
    mx = max(dns["queries"].max(), limit)
    for host, r in dns.iterrows():
        bad = r["queries"] >= limit
        color = "#dc2626" if bad else "#2563eb"
        rows.append(f"""<div class="hbar">
          <span class="mono">{host}</span>
          <div class="bar wide"><div style="width:{r['queries'] / mx * 100:.0f}%;background:{color}"></div>
            <i style="left:{limit / mx * 100:.0f}%" title="порог {limit}"></i></div>
          <span class="num">{r['queries']}</span></div>""")
    return "\n".join(rows)


def signatures_rows(df):
    a = df[df["event_type"] == "alert"]
    sig = pd.DataFrame({
        "sig": a["alert"].apply(lambda x: x["signature"]),
        "cat": a["alert"].apply(lambda x: x["category"]),
        "sev": a["alert"].apply(lambda x: x["severity"]),
    })
    top = sig.groupby(["sig", "cat", "sev"]).size().reset_index(name="n").sort_values("n", ascending=False)
    rows = []
    for _, r in top.iterrows():
        rows.append(f"""<tr><td>{html.escape(r['sig'])}</td><td class="small">{html.escape(r['cat'])}</td>
          <td>{sev_badge(r['sev'])}</td><td class="num">{r['n']}</td></tr>""")
    return "\n".join(rows)


PAGE = Template("""<!DOCTYPE html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Threat Monitor — отчет</title>
<style>
  * { box-sizing: border-box; }
  body { margin: 0; font-family: "Segoe UI", Roboto, Arial, sans-serif; background: #f3f4f6; color: #111827; }
  header { background: #111827; color: #fff; padding: 22px 32px; }
  header h1 { margin: 0; font-size: 22px; }
  header .sub { color: #9ca3af; font-size: 14px; margin-top: 4px; }
  .chip { display: inline-block; background: #1f2937; border-radius: 12px; padding: 3px 10px; margin: 8px 6px 0 0; font-size: 13px; }
  .chip.warn { background: #78350f; }
  main { max-width: 1200px; margin: 0 auto; padding: 24px; }
  .cards { display: grid; grid-template-columns: repeat(auto-fit, minmax(170px, 1fr)); gap: 14px; margin-bottom: 20px; }
  .card { background: #fff; border-radius: 10px; padding: 16px 18px; box-shadow: 0 1px 3px rgba(0,0,0,.08); }
  .card .v { font-size: 30px; font-weight: 700; }
  .card .l { color: #6b7280; font-size: 13px; }
  .card.red .v { color: #dc2626; } .card.amber .v { color: #d97706; }
  section { background: #fff; border-radius: 10px; padding: 18px 20px; margin-bottom: 20px; box-shadow: 0 1px 3px rgba(0,0,0,.08); }
  section h2 { margin: 0 0 12px; font-size: 17px; }
  .grid2 { display: grid; grid-template-columns: 1fr 1fr; gap: 20px; }
  .grid2 section { margin-bottom: 0; }
  @media (max-width: 900px) { .grid2 { grid-template-columns: 1fr; } }
  table { width: 100%; border-collapse: collapse; font-size: 14px; }
  th { text-align: left; color: #6b7280; font-weight: 600; font-size: 12px; text-transform: uppercase; border-bottom: 1px solid #e5e7eb; padding: 8px; }
  td { padding: 8px; border-bottom: 1px solid #f3f4f6; vertical-align: top; }
  .mono { font-family: Consolas, monospace; white-space: nowrap; }
  .num { text-align: right; font-variant-numeric: tabular-nums; white-space: nowrap; }
  .small { font-size: 12.5px; color: #4b5563; }
  .badge { display: inline-block; padding: 2px 9px; border-radius: 10px; font-size: 12px; font-weight: 600; white-space: nowrap; }
  .badge.red { background: #fee2e2; color: #b91c1c; }
  .badge.amber { background: #fef3c7; color: #92400e; }
  .badge.gray { background: #f3f4f6; color: #6b7280; }
  .bar { position: relative; background: #f3f4f6; border-radius: 4px; height: 10px; min-width: 90px; }
  .bar div { height: 100%; border-radius: 4px; }
  .badge.green { background: #dcfce7; color: #166534; }
  .badge.crit { background: #7f1d1d; color: #fff; }
  .bar .crit { background: #7f1d1d; } .bar .red { background: #dc2626; }
  .bar .amber { background: #f59e0b; } .bar .green { background: #16a34a; }
  .risk { display: flex; align-items: center; gap: 8px; margin-bottom: 4px; }
  .risk b { font-size: 16px; min-width: 24px; }
  .risk .bar { min-width: 60px; flex: 1; }
  .card .levels { font-size: 12px; color: #6b7280; margin-top: 4px; }
  .bar i { position: absolute; top: -3px; bottom: -3px; width: 2px; background: #111827; }
  .hbar { display: grid; grid-template-columns: 110px 1fr 40px; align-items: center; gap: 10px; margin: 9px 0; font-size: 14px; }
  .note { color: #6b7280; font-size: 12.5px; margin-top: 8px; }
  img { max-width: 100%; display: block; margin: 0 auto; }
  footer { text-align: center; color: #9ca3af; font-size: 12px; padding: 10px 0 30px; }
</style></head>
<body>
<header>
  <h1>Threat Monitor — отчет об угрозах</h1>
  <div class="sub">Сформирован $date</div>
  <span class="chip">Suricata: $events событий</span>
  <span class="chip $vt_cls">VirusTotal: $vt_mode</span>
</header>
<main>
  <div class="cards">
    <div class="card"><div class="v">$events</div><div class="l">событий в логе</div></div>
    <div class="card"><div class="v">$alerts</div><div class="l">алертов IDS</div></div>
    <div class="card"><div class="v">$checked</div><div class="l">IP проверено в VirusTotal</div></div>
    <div class="card amber"><div class="v">$threats_n</div><div class="l">угроз найдено</div>
      <div class="levels">$levels_line</div></div>
    <div class="card red"><div class="v">$blocked</div><div class="l">IP заблокировано (имитация)</div></div>
  </div>

  <section>
    <h2>Угрозы и реагирование</h2>
    <table>
      <tr><th>IP</th><th>Риск</th><th>Тип / источники</th><th class="num">Алерты</th><th>Критичность</th><th class="num">VT</th><th>Причина</th><th>Реакция</th></tr>
      $threat_rows
    </table>
  </section>

  <div class="grid2">
    <section>
      <h2>Репутация внешних IP (VirusTotal)</h2>
      <table>
        <tr><th>IP</th><th>Страна</th><th>Владелец</th><th>Детекты</th><th></th><th class="num">Реп.</th></tr>
        $vt_rows
      </table>
    </section>
    <section>
      <h2>DNS-запросы по хостам</h2>
      $dns_rows
      <div class="note">Черная черта — порог $dns_limit запросов. Выше порога — подозрение на DGA / DNS-туннель.</div>
    </section>
  </div>
  <br>

  <section>
    <h2>Сработавшие правила IDS</h2>
    <table>
      <tr><th>Сигнатура</th><th>Категория</th><th>Критичность</th><th class="num">Кол-во</th></tr>
      $sig_rows
    </table>
    <div class="note">Критичность по шкале Suricata (severity): 1 — высокая, 2 — средняя, 3 — низкая.</div>
  </section>

  <section><h2>Угрозы по уровням риска</h2><img src="$img_risk" alt="risk levels">
    <div class="note">Риск = 100 × (0.4 × VT + 0.3 × опасность атаки + 0.3 × частота), каждый фактор от 0 до 1.
      Уровни: 0–24 низкий, 25–49 средний, 50–74 высокий, 75–100 критический.</div></section>
  <section><h2>Топ-5 IP по событиям</h2><img src="$img_top" alt="top ips"></section>
  <section><h2>Активность по времени</h2><img src="$img_time" alt="timeline"></section>
</main>
<footer>Threat Monitor · итоговая работа</footer>
</body></html>
""")


def build(df, alerts, dns, threats, vt, dns_limit=50):
    sources = {r["source"] for r in vt.values()}
    if sources == {"api"}:
        vt_mode, vt_cls = "запрос к API сейчас", ""
    else:
        # ключа нет - данные из кэша настоящих ответов, показываю дату
        dates = sorted(r["checked"] for r in vt.values() if r["checked"])
        when = dates[-1] if dates else "?"
        vt_mode, vt_cls = f"сохраненные ответы API от {when}", "warn"

    page = PAGE.substitute(
        date=datetime.now().strftime("%d.%m.%Y %H:%M"),
        events=len(df),
        alerts=int(alerts["count"].sum()),
        checked=len(vt),
        threats_n=len(threats),
        levels_line=" · ".join(f"{short} {sum(t['risk_level'] == lvl for t in threats)}"
                               for lvl, short in [("критический", "крит."), ("высокий", "выс."),
                                                  ("средний", "сред."), ("низкий", "низк.")]),
        img_risk=img64(OUT + "/risk_levels.png"),
        blocked=sum(t["action"] == "block" for t in threats),
        vt_mode=vt_mode, vt_cls=vt_cls,
        threat_rows=threats_rows(threats),
        vt_rows=vt_rows(vt),
        dns_rows=dns_rows(dns, dns_limit),
        dns_limit=dns_limit,
        sig_rows=signatures_rows(df),
        img_top=img64(OUT + "/top_ips.png"),
        img_time=img64(timeline_chart(df)),
    )
    path = OUT + "/report.html"
    with open(path, "w", encoding="utf-8") as f:
        f.write(page)
    return path
