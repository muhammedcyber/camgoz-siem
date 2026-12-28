"""
UEBA - Kullanıcı ve Varlık Davranış Analizi (makine öğrenmesi).

Kurallar "bilinen kötü"yü arar. UEBA ise her kullanıcının "normal"ini öğrenir
ve ondan sapanları işaretler. Kural yazmadığımız bir saldırıyı da yakalayabilir.

Yöntem:
  1. Her kullanıcının her saatini bir satıra çevir (özellik çıkarımı)
  2. Isolation Forest modelini tüm saatlerle eğit (etiket gerekmez)
  3. Modelin "kolay izole ettiği", yani diğerlerine benzemeyen saatleri işaretle
  4. Neden anormal olduğunu kullanıcının kendi geçmişiyle karşılaştırarak açıkla
"""

import math

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from .. import config

FEATURES = ["success", "failure", "hosts", "ips", "new_ip", "off_hours", "hour_sin", "hour_cos"]

FEATURE_LABELS = {
    "success": "başarılı giriş",
    "failure": "başarısız giriş",
    "hosts": "farklı sunucu",
    "ips": "farklı kaynak IP",
}


def build_features(events: list[dict]) -> pd.DataFrame:
    df = pd.DataFrame([e for e in events if e["event_type"] in ("auth_success", "auth_failure")
                       and e["user"]])
    if df.empty:
        return df
    df["dt"] = pd.to_datetime([e for e in df["_dt"]])
    # Sadece sistemde gerçekten var olan (en az bir kez başarıyla giriş yapmış) hesaplar
    known = set(df.loc[df["event_type"] == "auth_success", "user"])
    df = df[df["user"].isin(known)].sort_values("dt")
    # Hesaba DIŞARIDAN yapılan saldırı denemeleri kullanıcının kendi davranışı değildir
    # (onları kurallar yakalar). Başarısız girişlerden sadece kullanıcının daha önce
    # başarıyla bağlandığı IP'lerden gelenleri sayarız (ör. şifreyi yanlış yazmak).
    own_ips = set(map(tuple, df.loc[df["event_type"] == "auth_success", ["user", "src_ip"]].values))
    df = df[(df["event_type"] == "auth_success")
            | df[["user", "src_ip"]].apply(tuple, axis=1).isin(own_ips)]
    df["bucket"] = df["dt"].dt.floor("h")

    # Bir IP bu kullanıcı için ilk kez mi görülüyor?
    df["first_ip"] = ~df.duplicated(["user", "src_ip"])

    g = df.groupby(["user", "bucket"])
    feat = pd.DataFrame({
        "success": g["event_type"].apply(lambda s: (s == "auth_success").sum()),
        "failure": g["event_type"].apply(lambda s: (s == "auth_failure").sum()),
        "hosts": g["host"].nunique(),
        "ips": g["src_ip"].nunique(),
        "new_ip": g["first_ip"].sum(),
        "event_ids": g["id"].apply(list),
        "host_list": g["host"].apply(lambda s: sorted(set(s))),
        "ip_list": g["src_ip"].apply(lambda s: sorted({x for x in s if x})),
    }).reset_index()

    hours = feat["bucket"].dt.hour
    feat["hour_sin"] = np.sin(2 * math.pi * hours / 24)
    feat["hour_cos"] = np.cos(2 * math.pi * hours / 24)
    feat["off_hours"] = hours.between(config.OFF_HOURS[0], config.OFF_HOURS[1] - 1).astype(int)

    # Kullanıcının ilk gününde her IP "yeni" görünür; bu öğrenme dönemini sıfırla
    first_day = feat.groupby("user")["bucket"].transform("min") + pd.Timedelta(days=1)
    feat.loc[feat["bucket"] < first_day, "new_ip"] = 0
    return feat


def _explain(row: pd.Series, history: pd.DataFrame) -> list[str]:
    reasons = []
    if row["off_hours"] and history["off_hours"].mean() < 0.05:
        reasons.append(f"saat {row['bucket']:%H:%M}'te aktif (bu kullanıcı normalde gece çalışmıyor)")
    if row["new_ip"]:
        reasons.append(f"daha önce hiç görülmemiş IP: {', '.join(row['ip_list'])}")
    for col, label in FEATURE_LABELS.items():
        mean, std = history[col].mean(), history[col].std() or 0.5
        # Belirgin sapma: kişinin ortalamasının 3 standart sapma üstü ve en az 4
        if row[col] >= max(4, mean + 3 * std):
            reasons.append(f"{int(row[col])} {label} (normalde ~{mean:.1f})")
    return reasons


def detect(events: list[dict]) -> list[dict]:
    feat = build_features(events)
    if len(feat) < 50:
        return []   # Anlamlı bir "normal" öğrenmek için yeterli veri yok

    model = IsolationForest(n_estimators=300, contamination=config.UEBA_CONTAMINATION,
                            random_state=42)
    X = feat[FEATURES].astype(float)
    model.fit(X)
    raw = -model.decision_function(X)                    # büyük = daha anormal
    feat["score"] = (raw - raw.min()) / (raw.max() - raw.min() + 1e-9)
    feat["flag"] = model.predict(X) == -1

    horizon = feat["bucket"].max() - pd.Timedelta(hours=config.UEBA_REPORT_HOURS)
    alerts = []
    for _, row in feat[feat["flag"] & (feat["bucket"] >= horizon)].iterrows():
        history = feat[(feat["user"] == row["user"]) & (feat["bucket"] < row["bucket"])]
        if len(history) < 5:
            continue
        reasons = _explain(row, history)
        # Tek başına "biraz fazla giriş" alarm için yetmez: ya güçlü bir sinyal
        # (gece aktivitesi / yeni IP) ya da birden fazla sapma olmalı.
        strong = row["off_hours"] or row["new_ip"]
        if not reasons or (not strong and len(reasons) < 2):
            continue
        ev_ids = [int(i) for i in row["event_ids"]]
        by_id = {e["id"]: e for e in events}
        ev = [by_id[i] for i in ev_ids]
        alerts.append({
            "rule_id": "CG-ML1",
            "title": "Olağandışı kullanıcı davranışı (UEBA)",
            "severity": "high" if row["score"] >= 0.8 else "medium",
            "tactic": "Lateral Movement" if row["hosts"] >= 3 else "Anomaly",
            "technique_id": "T1021" if row["hosts"] >= 3 else None,
            "technique": "Remote Services" if row["hosts"] >= 3 else None,
            "first_seen": ev[0]["ts"], "last_seen": ev[-1]["ts"],
            "user": row["user"], "src_ip": row["ip_list"][0] if row["ip_list"] else None,
            "host": row["host_list"][0],
            "score": round(float(row["score"]), 3),
            "evidence": ev_ids,
            "description": (f"Makine öğrenmesi modeli '{row['user']}' hesabının "
                            f"{row['bucket']:%d.%m %H:00} saatindeki davranışını anormal buldu "
                            f"(skor {row['score']:.2f}). Nedenler: " + "; ".join(reasons) + "."),
            "dedup_key": f"CG-ML1|{row['user']}|{row['bucket'].isoformat()}",
        })
    return alerts
