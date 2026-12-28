"""
"Bu ne demek?" içeriği: her olay tipinin sade Türkçe açıklaması.

Bu metinler yapay zeka tarafından değil elle yazılmıştır; öğrenirken yanlış bilgi
okunmasın diye. Yapay zeka yorumu arayüzde ayrıca istenir ve ayrı gösterilir.
"""

from . import config, storage

KNOWLEDGE = {
    "auth_failure": {
        "title": "Birisi giriş yapmayı denedi ama başaramadı",
        "meaning": "Makine, girilen kullanıcı adı ya da şifreyi kabul etmedi.",
        "normal": "Bir iki kez olması normaldir. Herkes şifresini yanlış yazar.",
        "suspicious": "Kısa sürede çok tekrarlanıyorsa, makinede olmayan hesap "
                      "adları deneniyorsa ya da kaynak tanımadığın bir IP ise.",
        "next": "Aynı kaynaktan hemen sonra başarılı bir giriş gelmiş mi, ona bak.",
    },
    "auth_success": {
        "title": "Bir hesapla giriş yapıldı",
        "meaning": "Makine kullanıcı adını ve şifreyi (ya da SSH anahtarını) doğru buldu ve oturum açtı.",
        "normal": "Kişinin alıştığı saatte ve alıştığı cihazdan gelmişse.",
        "suspicious": "Hemen öncesinde çok sayıda başarısız deneme varsa, gece yarısıysa ya da IP bu hesap "
                      "için yeniyse.",
        "next": "Girişten sonra bu hesabın ne yaptığına bak: yetki aldı mı, yeni hesap açtı mı?",
    },
    "privilege_escalation": {
        "title": "Bir kullanıcı yönetici yetkisiyle komut çalıştırdı",
        "meaning": "Linux'ta sudo, normal bir kullanıcının komutu root (en yetkili hesap) olarak "
                   "çalıştırmasını sağlar.",
        "normal": "Program kurmak ya da servis yeniden başlatmak gibi bakım işlerinde her gün görülür.",
        "suspicious": "COMMAND kısmında /bin/bash gibi bir kabuk varsa ya da oturum tanımadığın bir IP'den "
                      "açılmışsa.",
        "next": "Mesajdaki COMMAND= kısmını oku. Hangi komutun çalıştığı orada yazar.",
    },
    "user_created": {
        "title": "Yeni bir kullanıcı hesabı açıldı",
        "meaning": "Makinede daha önce olmayan bir hesap oluşturuldu.",
        "normal": "Yeni biri işe başladığında ya da bir program kendi hesabını kurduğunda.",
        "suspicious": "Kimsenin haberi yoksa. Saldırganlar tekrar girebilmek için böyle arka kapı hesabı bırakır.",
        "next": "Hesabı kimin açtığını bul ve yetkili bir gruba eklenip eklenmediğine bak.",
    },
    "group_member_added": {
        "title": "Bir hesap yetkili gruba eklendi",
        "meaning": "Hesap artık o grubun haklarına sahip. sudo ya da Domain Admins grubu tam yetki demektir.",
        "normal": "Yönetici değişikliğinde, planlı ve haberli yapılırsa.",
        "suspicious": "Hesap birkaç dakika önce açılmışsa. Bu, arka kapı kurmanın tipik işaretidir.",
        "next": "İşlemi yapan hesabın o gece başka neler yaptığını incele.",
    },
    "firewall_block": {
        "title": "Güvenlik duvarı bir bağlantıyı engelledi",
        "meaning": "Makinenin güvenlik duvarı (ufw), bu adresten gelen paketi içeri almadan geri çevirdi. "
                   "Saldırı makineye hiç ulaşamadı.",
        "normal": "Yanlış yapılandırılmış bir cihaz ya da tarama trafiği zaman zaman engellenebilir.",
        "suspicious": "Aynı adres kısa sürede çok kez engelleniyorsa, ısrarla içeri girmeye çalışıyor demektir.",
        "next": "Bu adresten daha önce engellenmemiş (duvar açılmadan gelen) giriş denemeleri var mı, ona bak.",
    },
    "log_cleared": {
        "title": "Güvenlik günlüğü silindi",
        "meaning": "Windows, günlük silindiğinde bile bunu yeni günlüğün ilk satırına yazar.",
        "normal": "Neredeyse hiçbir zaman. Planlı bakımda bile önce yedek alınır.",
        "suspicious": "Her zaman. Saldırganlar izlerini gizlemek için günlüğü siler.",
        "next": "Silinen kısmın kopyası Camgöz'de duruyor. Bu saatten önceki olayları incele.",
    },
}

CODES = {
    "4624": "Windows'un \"oturum açıldı\" olay numarası",
    "4625": "Windows'un \"oturum açılamadı\" olay numarası",
    "4720": "Windows'un \"hesap oluşturuldu\" olay numarası",
    "4728": "Windows'un \"etki alanı grubuna üye eklendi\" olay numarası",
    "4732": "Windows'un \"yerel gruba üye eklendi\" olay numarası",
    "4756": "Windows'un \"evrensel gruba üye eklendi\" olay numarası",
    "1102": "Windows'un \"günlük temizlendi\" olay numarası",
    "invalid_user": "Denenen kullanıcı adı bu makinede hiç yok, yani tahmin ediliyor",
    "failed_password": "Kullanıcı var ama şifre yanlış",
    "accepted": "SSH girişi kabul edildi",
    "local_auth_failure": "Makinenin kendi ekranında ya da sudo'da şifre yanlış girildi",
    "local_session": "Makinenin kendi ekranından oturum açıldı",
    "ufw_block": "Güvenlik duvarının (ufw) bir bağlantıyı engellediğini gösteren kayıt",
}


def explain_event(event_id: int) -> dict | None:
    with storage.session() as db:
        row = db.execute("SELECT * FROM events WHERE id = ?", (event_id,)).fetchone()
        if not row:
            return None
        e = dict(row)
        # Bağlam: aynı kaynaktan, bu olaydan önceki ve sonraki 30 dakikada neler olmuş?
        key, value = ("src_ip", e["src_ip"]) if e["src_ip"] else ("user", e["user"])
        nearby = storage.rows_to_dicts(db.execute(
            f"""SELECT id, ts, host, event_type, user, src_ip, message FROM events
                WHERE {key} = ? AND abs(julianday(ts) - julianday(?)) <= 30.0 / 1440
                ORDER BY abs(julianday(ts) - julianday(?)), id LIMIT 200""",
            (value, e["ts"], e["ts"])))
    fields = [("Zaman", e["ts"][:19].replace("T", " "), "Olayın gerçekleştiği an"),
              ("Makine", e["host"], "Olayın yaşandığı bilgisayar")]
    if e["user"]:
        fields.append(("Hesap", e["user"], "Denenen ya da işlemi yapan kullanıcı"))
    if e["src_ip"]:
        fields.append(("Kaynak IP", e["src_ip"], "İç ağdaki bir cihaz" if config.is_internal(e["src_ip"])
                       else "İnternetten gelen bir adres"))
    elif e["event_type"].startswith("auth"):
        fields.append(("Kaynak", "yerel ekran", "Ağdan değil, makinenin başından denenmiş"))
    if e["event_code"]:
        fields.append(("Olay kodu", e["event_code"], CODES.get(e["event_code"], "Olayı üreten işlem")))
    e.pop("fingerprint", None)
    return {"event": e, "fields": [{"name": n, "value": v, "note": t} for n, v, t in fields],
            "nearby": {"by": value, "total": len(nearby),
                       "failures": sum(n["event_type"] == "auth_failure" for n in nearby),
                       "successes": sum(n["event_type"] == "auth_success" for n in nearby),
                       "events": sorted(nearby[:12], key=lambda n: (n["ts"], n["id"]))},
            **KNOWLEDGE.get(e["event_type"], {})}
