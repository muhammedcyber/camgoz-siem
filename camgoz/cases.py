"""
Vaka oluşturma: aynı saldırının parçası olan alarmları tek başlık altında toplar.

İki alarm şu durumlarda bağlanır:
  - 12 saat içinde aynı IP ya da aynı hesapla ilgiliyse
  - 15 dakika içinde aynı makinede yaşandıysa
Böylece analist 11 ayrı alarm yerine 3 hikâye okur.
"""

from datetime import datetime, timedelta

SEVERITY = ["critical", "high", "medium", "low"]


def _linked(a: dict, b: dict) -> bool:
    gap = max(a["_start"], b["_start"]) - min(a["_end"], b["_end"])
    same_entity = (a["src_ip"] and a["src_ip"] == b["src_ip"]) or (a["user"] and a["user"] == b["user"])
    if same_entity and gap <= timedelta(hours=12):
        return True
    return a["host"] == b["host"] and gap <= timedelta(minutes=15)


def build(alerts: list[dict]) -> list[dict]:
    items = [{**a, "_start": datetime.fromisoformat(a["first_seen"]),
              "_end": datetime.fromisoformat(a["last_seen"])} for a in alerts]
    items.sort(key=lambda a: (a["_start"], a["id"]))
    parent = list(range(len(items)))

    def root(i):
        while parent[i] != i:
            i = parent[i]
        return i

    for i in range(len(items)):
        for j in range(i):
            if _linked(items[i], items[j]):
                parent[root(i)] = root(j)

    groups: dict[int, list[dict]] = {}
    for i, a in enumerate(items):
        groups.setdefault(root(i), []).append(a)

    cases = []
    for group in groups.values():
        lead = min(group, key=lambda a: (SEVERITY.index(a["severity"]), a["_start"]))
        cases.append({
            "id": group[0]["id"], "lead_id": lead["id"], "title": _title(group, lead), "summary": _summary(group),
            "severity": lead["severity"],
            "first_seen": group[0]["first_seen"], "last_seen": max(group, key=lambda a: a["_end"])["last_seen"],
            "open": sum(a["status"] in ("new", "investigating") for a in group),
            "new": sum(a["status"] == "new" for a in group),
            "users": sorted({a["user"] for a in group if a["user"]}),
            "ips": sorted({a["src_ip"] for a in group if a["src_ip"]}),
            "hosts": sorted({a["host"] for a in group if a["host"]}),
            "alerts": [{k: v for k, v in a.items() if not k.startswith("_")} for a in group],
        })
    cases.sort(key=lambda c: c["last_seen"], reverse=True)
    cases.sort(key=lambda c: (c["open"] == 0, SEVERITY.index(c["severity"])))
    return cases


def _summary(group: list[dict]) -> str:
    """Vakayı kural adı bilmeyen birinin de anlayacağı bir cümleyle anlatır."""
    by = {}
    for a in group:
        by.setdefault(a["rule_id"], a)
    account = f"{by['CG-005']['user']} adında yeni bir yönetici hesabı açıldı" if "CG-005" in by else ""
    if "CG-002" in by:
        first = f"{by['CG-002']['user']} hesabının parolası tuttu"
        return f"{first}, ardından {account}." if account else f"{first}. Hesap ele geçirilmiş olabilir."
    if "CG-006" in by:
        return (f"Önce {account}, sonra güvenlik günlüğü silindi." if account
                else "Güvenlik günlüğü silindi. Biri izlerini gizlemeye çalışıyor olabilir.")
    if account:
        return account[0].upper() + account[1:] + ". Kimin açtığını doğrula."
    if "CG-009" in by:
        return "Önce portlar tarandı, hemen ardından giriş denendi — bu hedefli bir saldırı girişimidir."
    if "CG-010" in by:
        return "Tek bir kaynak kısa sürede birden çok makineye girdi. Ağda yayılma (lateral movement) olabilir."
    if "CG-003" in by:
        return "Hepsi tek bir adresten geldi. Bu denemelerden sonra giriş yakalanmadı."
    if "CG-001" in by:
        return "Parola art arda deneniyor. Henüz tutan olmadı."
    if "CG-007" in by:
        return "Dış ağdan açılan bir oturumda yönetici yetkisi kullanıldı."
    if "CG-008" in by:
        return "Çok sayıda farklı port tarandı, güvenlik duvarı engelledi. Saldırının keşif adımı olabilir."
    return "Hesap alışılmadık bir saatte ya da yerden kullanıldı. Sahibine sor."


def _title(group: list[dict], lead: dict) -> str:
    rules = {a["rule_id"] for a in group}
    host = lead["host"]
    if "CG-002" in rules:
        return f"{host} makinesine parola denenerek girildi"
    if "CG-006" in rules:
        return f"{host} üzerinde iz silindi"
    if "CG-005" in rules:
        return f"{host} üzerinde şüpheli yönetici hesabı açıldı"
    if "CG-009" in rules:
        return f"{host} makinesine keşiften sonra saldırıldı"
    if "CG-010" in rules:
        return f"{host} üzerinden ağda yayılma görüldü"
    if "CG-003" in rules:
        return f"{host} üzerinde çok sayıda hesap denendi"
    if "CG-001" in rules:
        return f"{host} makinesine parola deneniyor"
    if "CG-008" in rules:
        return f"{host} makinesinde port taraması yapıldı"
    if lead["user"]:
        return f"{lead['user']} hesabında alışılmadık hareket"
    return lead["title"]
