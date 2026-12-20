# Telegram-бот для Threat Monitor
# по кнопке/команде запускает анализ (monitor.run) и присылает итог, графики и html-отчет
# запуск: python bot.py   (нужен TG_BOT_TOKEN в .env)
#
# сделан на голом requests через long polling, без лишних библиотек

import html
import json
import os
import time

import requests

import monitor

monitor.read_env()
TOKEN = os.environ.get("TG_BOT_TOKEN")
# если TG_CHAT_ID задан - бот отвечает только этому чату, если нет - всем
ALLOWED = os.environ.get("TG_CHAT_ID")
API = f"https://api.telegram.org/bot{TOKEN}/"

KEYBOARD = {"inline_keyboard": [
    [{"text": "🔍 Проверить сеть", "callback_data": "scan"}],
    [{"text": "📄 Последний отчет", "callback_data": "report"},
     {"text": "⛔ Блок-лист", "callback_data": "blocklist"}],
]}

HELP = ("🛡 <b>Threat Monitor</b>\n\n"
        "Анализирую лог Suricata, проверяю внешние IP в VirusTotal, "
        "реагирую на угрозы и присылаю отчет.\n\n"
        "/scan — запустить проверку\n"
        "/report — последний отчет без новой проверки\n"
        "/blocklist — заблокированные IP")


def tg(method, files=None, **params):
    # reply_markup телеграм ждет строкой json
    if "reply_markup" in params:
        params["reply_markup"] = json.dumps(params["reply_markup"])
    r = requests.post(API + method, data=params, files=files, timeout=60)
    if not r.ok:
        print("ошибка telegram:", r.text)
    return r.json()


def send(chat, text, buttons=False):
    params = {"chat_id": chat, "text": text, "parse_mode": "HTML"}
    if buttons:
        params["reply_markup"] = KEYBOARD
    tg("sendMessage", **params)


LEVEL_ICON = {"критический": "🟥", "высокий": "🔴", "средний": "🟡", "низкий": "🟢"}
ACTION_TEXT = {"block": "заблокирован + уведомление", "notify": "уведомление",
               "warn": "предупреждение", "log": "записан в журнал"}


def summary_text(events, alerts, threats, vt):
    blocked = [t for t in threats if t["action"] == "block"]
    src = {r["source"] for r in vt.values()}
    vt_mode = "запрос к API" if src == {"api"} else "сохраненные ответы API"

    lines = ["🛡 <b>Результаты проверки</b>", "",
             f"📄 Событий в логе: <b>{events}</b>",
             f"🚨 Алертов IDS: <b>{alerts}</b>",
             f"🔎 Проверено в VirusTotal: <b>{len(vt)}</b> ({vt_mode})",
             f"⚠️ Найдено угроз: <b>{len(threats)}</b>",
             "      " + " · ".join(f"{LEVEL_ICON[lvl]} {sum(t.get('risk_level') == lvl for t in threats)}"
                                    for lvl in LEVEL_ICON),
             f"⛔ Заблокировано (имитация): <b>{len(blocked)}</b>", ""]

    for t in threats:
        icon = LEVEL_ICON.get(t.get("risk_level"), "⚠️")
        lines.append(f"{icon} <code>{t['ip']}</code> — {t['type']}")
        if "risk_score" in t:
            lines.append(f"      риск <b>{t['risk_score']}</b> ({t['risk_level']})")
        details = []
        if t["alerts"]:
            details.append(f"алертов: {t['alerts']}")
        if t["severity"]:
            details.append(f"критичность: {t['severity']}")
        if t["vt_malicious"] is not None:
            details.append(f"VT: {t['vt_malicious']} детектов")
        if not details:  # для dns угрозы
            details.append(html.escape(t["reason"]))
        lines.append("      " + ", ".join(details))
        lines.append("      ➜ " + ACTION_TEXT.get(t["action"], "требует внимания"))
    return "\n".join(lines)


def send_files(chat):
    # графики одним альбомом + html отчет файлом
    with open(monitor.OUT + "/risk_levels.png", "rb") as f0, \
            open(monitor.OUT + "/top_ips.png", "rb") as f1, open(monitor.OUT + "/timeline.png", "rb") as f2:
        media = [{"type": "photo", "media": "attach://risk",
                  "caption": "Уровни риска, топ-5 IP и активность по времени"},
                 {"type": "photo", "media": "attach://top"},
                 {"type": "photo", "media": "attach://time"}]
        tg("sendMediaGroup", files={"risk": f0, "top": f1, "time": f2}, chat_id=chat, media=json.dumps(media))
    with open(monitor.OUT + "/report.html", "rb") as f:
        tg("sendDocument", files={"document": f}, chat_id=chat,
           caption="📊 Полный отчет — открой файл в браузере", reply_markup=KEYBOARD)


def do_scan(chat):
    send(chat, "⏳ Запускаю проверку... С ключом VirusTotal это займет около 2 минут "
               "(лимит бесплатного API — 4 запроса в минуту).")
    try:
        res = monitor.run(notify=False)
    except Exception as e:
        send(chat, f"❌ Ошибка при анализе: {html.escape(str(e))}")
        return
    send(chat, summary_text(res["events"], res["alerts"], res["threats"], res["vt"]))
    send_files(chat)


def do_report(chat):
    path = monitor.OUT + "/report.json"
    if not os.path.exists(path):
        send(chat, "Отчета еще нет, сначала запусти проверку", buttons=True)
        return
    with open(path, encoding="utf-8") as f:
        rep = json.load(f)
    alerts = sum(t["alerts"] for t in rep["threats"])
    text = summary_text(rep["events_in_log"], alerts, rep["threats"], rep["virustotal"])
    text = text.replace("Результаты проверки", "Последний отчет от " + rep["date"])
    send(chat, text)
    send_files(chat)


def do_blocklist(chat):
    path = monitor.OUT + "/blocklist.txt"
    ips = open(path).read().split() if os.path.exists(path) else []
    if ips:
        send(chat, "⛔ <b>Заблокированные IP (имитация):</b>\n" +
             "\n".join(f"<code>{ip}</code>" for ip in ips), buttons=True)
    else:
        send(chat, "Блок-лист пуст", buttons=True)


def handle(chat, cmd):
    if ALLOWED and str(chat) != ALLOWED:
        send(chat, "Нет доступа")
        return
    if cmd in ("scan", "/scan"):
        do_scan(chat)
    elif cmd in ("report", "/report"):
        do_report(chat)
    elif cmd in ("blocklist", "/blocklist"):
        do_blocklist(chat)
    else:
        send(chat, HELP, buttons=True)


def main():
    if not TOKEN:
        print("Нет TG_BOT_TOKEN. Создай бота у @BotFather и впиши токен в .env")
        return
    me = tg("getMe")
    print("Бот запущен: @" + me["result"]["username"])
    tg("setMyCommands", commands=json.dumps([
        {"command": "scan", "description": "Запустить проверку"},
        {"command": "report", "description": "Последний отчет"},
        {"command": "blocklist", "description": "Заблокированные IP"},
    ]))

    offset = 0
    while True:
        try:
            r = requests.get(API + "getUpdates", params={"offset": offset, "timeout": 30}, timeout=40)
            updates = r.json().get("result", [])
        except requests.RequestException as e:
            print("нет связи с telegram, пробую еще раз:", e)
            time.sleep(5)
            continue

        for u in updates:
            offset = u["update_id"] + 1
            if "callback_query" in u:
                q = u["callback_query"]
                tg("answerCallbackQuery", callback_query_id=q["id"])
                chat, cmd = q["message"]["chat"]["id"], q["data"]
            elif "message" in u and "text" in u["message"]:
                chat, cmd = u["message"]["chat"]["id"], u["message"]["text"].split("@")[0]
            else:
                continue
            print(f"чат {chat}: {cmd}")  # тут же видно chat id для TG_CHAT_ID
            handle(chat, cmd)


if __name__ == "__main__":
    main()
