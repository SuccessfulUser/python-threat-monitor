# Генерирует тестовый лог Suricata (формат eve.json, одна строка = одно событие)
# Настоящей Suricata под рукой нет, поэтому делаю примерно похожие данные

import json
import random
from datetime import datetime, timedelta

random.seed(42)

hosts = ["192.168.1.10", "192.168.1.15", "192.168.1.23", "192.168.1.42", "192.168.1.77"]
normal_ips = ["8.8.8.8", "1.1.1.1", "140.82.121.4"]
domains = ["google.com", "yandex.ru", "github.com", "python.org", "microsoft.com", "wikipedia.org"]

# атакующие: ip -> [(сигнатура, категория, severity, порт)]
attackers = {
    "185.220.101.45": [("ET SCAN Potential SSH Scan", "Attempted Information Leak", 2, 22),
                       ("ET SCAN Nmap Scripting Engine User-Agent Detected", "Web Application Attack", 1, 80)],
    "45.155.205.233": [("ET EXPLOIT Apache log4j RCE Attempt (CVE-2021-44228)", "Attempted Administrator Privilege Gain", 1, 8080)],
    "194.26.29.113": [("ET SCAN Suspicious inbound to mySQL port 3306", "Potentially Bad Traffic", 2, 3306)],
    "103.75.201.4": [("ET POLICY RDP connection attempt from external network", "Misc activity", 3, 3389)],
}

start = datetime(2026, 12, 19, 9, 0, 0)
events = []


def event(sec, etype, src, sport, dst, dport, proto):
    t = start + timedelta(seconds=sec)
    return {
        "timestamp": t.strftime("%Y-%m-%dT%H:%M:%S.%f") + "+0300",
        "flow_id": random.randint(10**14, 10**15),
        "in_iface": "eth0",
        "event_type": etype,
        "src_ip": src, "src_port": sport,
        "dest_ip": dst, "dest_port": dport,
        "proto": proto,
    }


# обычный трафик
for i in range(120):
    e = event(random.randint(0, 7200), "flow", random.choice(hosts), random.randint(40000, 65000),
              random.choice(normal_ips), 443, "TCP")
    e["flow"] = {"pkts_toserver": random.randint(5, 50), "bytes_toserver": random.randint(500, 50000)}
    events.append(e)

# обычные dns запросы
for h in hosts:
    for i in range(random.randint(5, 15)):
        e = event(random.randint(0, 7200), "dns", h, random.randint(40000, 65000), "192.168.1.1", 53, "UDP")
        e["dns"] = {"type": "query", "id": random.randint(1, 65535), "rrname": random.choice(domains), "rrtype": "A"}
        events.append(e)

# "зараженный" хост - куча запросов на рандомные поддомены
for i in range(140):
    name = "".join(random.choices("abcdefghijklmnopqrstuvwxyz0123456789", k=20))
    e = event(3600 + i * 10, "dns", "192.168.1.42", random.randint(40000, 65000), "192.168.1.1", 53, "UDP")
    e["dns"] = {"type": "query", "id": random.randint(1, 65535), "rrname": name + ".data-sync-cdn.xyz", "rrtype": "TXT"}
    events.append(e)

# алерты от атакующих
sid = 2001000
for ip, rules in attackers.items():
    for sig, cat, sev, port in rules:
        sid += 1
        for i in range(random.randint(4, 25)):
            e = event(random.randint(0, 7200), "alert", ip, random.randint(1024, 65000),
                      random.choice(hosts), port, "TCP")
            e["alert"] = {"action": "allowed", "gid": 1, "signature_id": sid, "rev": 1,
                          "signature": sig, "category": cat, "severity": sev}
            events.append(e)

events.sort(key=lambda x: x["timestamp"])
with open("data/eve.json", "w", encoding="utf-8") as f:
    for e in events:
        f.write(json.dumps(e) + "\n")

print("готово, событий:", len(events))
