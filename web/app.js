/* Camgöz arayüzü: framework yok, saf JavaScript.
   Log içeriğini saldırgan yazmış olabilir (ör. kullanıcı adı yerine <script>).
   Bu yüzden ekrana basılan her veri esc() fonksiyonundan geçer. */
(() => {
const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const view = $("#view");
const S = { hours: 24, status: null, page: "", filter: { q: "", event_type: "", host: "", since: "", until: "", offset: 0 }, seen: "" };

const SEV = { critical: "Kritik", high: "Yüksek", medium: "Orta", low: "Düşük" };
const STATUS = { new: "Yeni", investigating: "İnceleniyor", resolved: "Çözüldü", false_positive: "Yanlış alarm" };
const KIND = { auth_success: "Giriş yapıldı", auth_failure: "Giriş başarısız", privilege_escalation: "Yetki aldı",
  user_created: "Hesap açıldı", group_member_added: "Gruba eklendi", log_cleared: "Günlük silindi", firewall_block: "Duvar engelledi" };
const STEP = { "CG-001": "Parola denemesi", "CG-002": "İçeri girildi", "CG-003": "Hesap taraması", "CG-004": "Gece girişi",
  "CG-005": "Yönetici hesabı açıldı", "CG-006": "Günlük silindi", "CG-007": "Root yetkisi alındı", "CG-ML1": "Alışılmadık davranış" };
const TACTIC = { "Reconnaissance": "Keşif", "Initial Access": "İlk erişim", "Credential Access": "Parola ele geçirme", "Privilege Escalation": "Yetki yükseltme",
  "Persistence": "Kalıcılık", "Defense Evasion": "İz gizleme", "Lateral Movement": "Ağda yayılma", "Anomaly": "Davranış sapması" };

const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const num = n => Number(n).toLocaleString("tr-TR");
const p2 = n => String(n).padStart(2, "0");
const hm = t => { const d = new Date(t); return `${p2(d.getHours())}:${p2(d.getMinutes())}`; };
const hms = t => `${hm(t)}:${p2(new Date(t).getSeconds())}`;
const day = t => new Date(t).toLocaleDateString("tr-TR", { day: "numeric", month: "long" });
const span = (a, b) => hm(a) === hm(b) && day(a) === day(b) ? `${day(a)} ${hm(a)}` : day(a) === day(b) ? `${day(a)}, ${hm(a)} ile ${hm(b)} arası` : `${day(a)} ${hm(a)} ile ${day(b)} ${hm(b)} arası`;
const mitre = id => id ? `<a target="_blank" rel="noopener" href="https://attack.mitre.org/techniques/${esc(id.replace(".", "/"))}/">${esc(id)}</a>` : "";
const live = () => S.status?.mode === "live";

async function api(path, body, method = body === undefined ? "GET" : "POST") {
  const r = await fetch("/api" + path, { method, headers: { "Content-Type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  if (r.status === 401 && !path.startsWith("/auth/")) gate();
  if (!r.ok) throw new Error((await r.json().catch(() => ({}))).detail || "Camgöz yanıt vermedi");
  return r.json();
}
function toast(t) { const el = $("#toast"); el.textContent = t; el.classList.add("on"); clearTimeout(el.h); el.h = setTimeout(() => el.classList.remove("on"), 2600); }
const top = (title, sub = "", act = "") => `<header class="top"><div><h1>${title}</h1>${sub ? `<p>${sub}</p>` : ""}</div>${act ? `<div class="top-act">${act}</div>` : ""}</header>`;
const range = () => `<div class="seg" role="group" aria-label="Zaman aralığı">${[[1, "1 saat"], [24, "24 saat"], [168, "7 gün"], [720, "30 gün"]].map(([h, x]) => `<button data-h="${h}" aria-pressed="${h === S.hours}">${x}</button>`).join("")}</div>`;
const bindRange = () => $$("[data-h]").forEach(b => b.onclick = () => { S.hours = +b.dataset.h; route(); });
const bytes = n => n >= 1e12 ? (n / 1e12).toLocaleString("tr-TR", { maximumFractionDigits: 1 }) + " TB" : n >= 1e9 ? (n / 1e9).toLocaleString("tr-TR", { maximumFractionDigits: 1 }) + " GB" : n >= 1e6 ? (n / 1e6).toLocaleString("tr-TR", { maximumFractionDigits: 1 }) + " MB" : Math.ceil(n / 1e3) + " KB";
const pct = n => "%" + Number(n).toLocaleString("tr-TR", { maximumFractionDigits: 1 });
const sorted = o => Object.entries(o).sort((a, b) => b[1] - a[1]);

/* ---------- grafikler (Apache ECharts, yerel dosya) ----------
   Makine adı gibi değerler logdan gelir. İpuçları HTML değil "richText" olarak çizilir ki
   log içine yazılmış bir <script> tarayıcıda çalışmasın. */
const charts = [];
const css = n => getComputedStyle(document.documentElement).getPropertyValue("--" + n).trim();
function draw(el, option) {
  el = typeof el === "string" ? $(el) : el; if (!el) return;
  const c = echarts.init(el), soft = css("soft"), font = "Geist, Segoe UI, sans-serif";
  const ax = a => a && ({ ...a, axisLine: { lineStyle: { color: css("axis") }, show: a.type === "category" }, axisTick: { show: false }, axisLabel: { color: soft, fontFamily: font, hideOverlap: true, ...a.axisLabel }, splitLine: { lineStyle: { color: css("grid") }, show: a.type === "value" } });
  c.setOption({ animationDuration: 300, textStyle: { fontFamily: font }, grid: { left: 4, right: 8, top: 14, bottom: 4, containLabel: true }, ...option,
    legend: option.legend && { top: 0, right: 0, icon: "roundRect", itemWidth: 9, itemHeight: 9, itemGap: 18, textStyle: { color: soft, fontFamily: font }, inactiveColor: css("axis"), ...option.legend },
    tooltip: option.tooltip === null ? undefined : { trigger: "axis", renderMode: "richText", confine: true, backgroundColor: css("card"), borderColor: css("axis"), textStyle: { color: css("text"), fontFamily: font, fontSize: 13 }, axisPointer: { type: "line", lineStyle: { color: soft, type: "solid" }, shadowStyle: { color: css("pick"), opacity: .5 } }, ...option.tooltip },
    xAxis: ax(option.xAxis), yAxis: ax(option.yAxis) });
  charts.push(c); return c;
}
const clearCharts = () => { while (charts.length) charts.pop().dispose(); };
addEventListener("resize", () => charts.forEach(c => c.resize()));
const TOOLS = `<div class="tools"><button class="ico" data-save title="Grafiği resim olarak indir" aria-label="Grafiği indir"><svg viewBox="0 0 24 24"><path d="M12 4v11M7.500 11l4.500 4.500 4.500-4.500M5 20h14"/></svg></button><button class="ico" data-big title="Büyüt ya da küçült" aria-label="Büyüt ya da küçült"><svg viewBox="0 0 24 24"><path d="M9 4H4v5M15 4h5v5M9 20H4v-5M15 20h5v-5"/></svg></button></div>`;
function bindTools() {
  const of = b => { const box = b.closest(".card"); return [box, echarts.getInstanceByDom($(".chart", box))]; };
  $$("[data-big]").forEach(b => b.onclick = () => { const [box, c] = of(b); box.classList.toggle("big"); $("#scrim").hidden = !box.classList.contains("big"); c?.resize(); });
  $$("[data-save]").forEach(b => b.onclick = () => { const [box, c] = of(b); if (!c) return; const a = document.createElement("a"); a.href = c.getDataURL({ pixelRatio: 2, backgroundColor: css("card") }); a.download = `camgoz-${$("h2", box).textContent.toLocaleLowerCase("tr").replaceAll(" ", "-")}.png`; a.click(); });
}
const unbig = () => { const b = $(".card.big"); if (b) { b.classList.remove("big"); $("#scrim").hidden = true; charts.forEach(c => c.resize()); } };

/* ---------- sol çubuk ---------- */
async function status() {
  const s = S.status = await api("/status");
  $("#nav-open").textContent = $("#bell-n").textContent = s.open_cases || "";
  $("#ai-dot").className = s.ai.model_ready ? "on" : "";
  $$("[data-mode]").forEach(b => b.setAttribute("aria-pressed", b.dataset.mode === s.mode));
  $("#ai-state").textContent = s.ai.model_ready ? `Yapay zeka hazır (${s.ai.model})` : s.ai.online ? `${s.ai.model} modeli inmemiş` : "Yapay zeka kapalı. Ollama'yı açınca çalışır.";
  return s;
}
$$("[data-mode]").forEach(b => b.onclick = async () => {
  b.disabled = true;
  try { await api("/mode", { mode: b.dataset.mode }); S.filter = { q: "", event_type: "", host: "", since: "", until: "", offset: 0 }; await status(); if (location.hash.startsWith("#/alerts/")) location.hash = "#/alerts"; else route(); }
  catch (e) { toast(e.message); } finally { b.disabled = false; }
});

/* ---------- üst çubuk ---------- */
const keep = (k, v) => { try { localStorage.setItem(k, v); } catch {} };
function theme(t, redraw = true) {
  document.documentElement.dataset.theme = t; keep("camgoz-tema", t);
  const b = $("#theme"); b.title = t === "dark" ? "Açık temaya geç" : "Koyu temaya geç"; b.setAttribute("aria-label", b.title);
  if (redraw && charts.length) route();
}
$("#theme").onclick = () => theme(document.documentElement.dataset.theme === "dark" ? "light" : "dark");
theme(document.documentElement.dataset.theme, false);
$("#fold").onclick = () => { const h = document.documentElement; h.dataset.rail = h.dataset.rail === "closed" ? "open" : "closed"; keep("camgoz-menu", h.dataset.rail); charts.forEach(c => c.resize()); };
$("#find").onsubmit = e => { e.preventDefault(); const i = $("#find input"); S.filter = { q: i.value.trim(), event_type: "", host: "", since: "", until: "", offset: 0 }; i.value = ""; i.blur(); location.hash === "#/events" ? route() : location.hash = "#/events"; };
addEventListener("keydown", e => { if (e.key === "/" && !/INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName)) { e.preventDefault(); $("#find input").focus(); } if (e.key === "Escape") { closeAlarm(); closeNotif(); closeWho(); unbig(); } });

/* ---------- zil bildirimleri ---------- */
// Bugünse sadece saat, dünse "Dün HH:MM", daha eskiyse "24 Ara HH:MM" — tarih gizlenince sıra karışık görünmesin.
function notifTime(iso) {
  if (!iso) return "";
  const d = new Date(iso), now = new Date();
  const days = Math.round((new Date(now.getFullYear(), now.getMonth(), now.getDate()) - new Date(d.getFullYear(), d.getMonth(), d.getDate())) / 86400000);
  if (days <= 0) return hm(iso);
  if (days === 1) return "Dün " + hm(iso);
  return d.toLocaleDateString("tr-TR", { day: "numeric", month: "short" }) + " " + hm(iso);
}
async function openNotif() {
  const panel = $("#notif"); if (!panel) return;
  let rows; try { rows = await api("/notifications"); } catch { return; }
  rows.sort((a, b) => (b.first_seen || "").localeCompare(a.first_seen || ""));   // en yeni üstte
  panel.innerHTML = `<div class="notif-head"><b>Bildirimler</b><a class="link" href="#/alerts">Hepsini gör</a></div>`
    + (rows.length ? `<ul class="notif-list">${rows.map(a => `<li><button class="notif-item ${a.severity}" data-id="${a.id}"><span class="dot"></span><span class="nx"><b>${esc(STEP[a.rule_id] || a.title)}</b><small>${esc([a.host, a.user].filter(Boolean).join(" · ")) || "—"}</small></span><time>${notifTime(a.first_seen)}</time></button></li>`).join("")}</ul>`
      : `<p class="notif-empty">Açık alarm yok. Sistem sakin.</p>`);
  panel.hidden = false; $("#bell").setAttribute("aria-expanded", "true");
  $$(".notif-item", panel).forEach(b => b.onclick = () => { location.hash = `#/alerts/${b.dataset.id}`; closeNotif(); });
  const all = $(".notif-head .link", panel); if (all) all.onclick = closeNotif;
}
function closeNotif() { const p = $("#notif"); if (p && !p.hidden) { p.hidden = true; $("#bell").setAttribute("aria-expanded", "false"); } }
$("#bell").onclick = e => { e.preventDefault(); $("#notif").hidden ? openNotif() : closeNotif(); };
document.addEventListener("click", e => { if (!e.target.closest(".bell-wrap")) closeNotif(); });

/* ---------- yönlendirme ---------- */
const roleTr = r => r === "admin" ? "Yönetici" : r === "viewer" ? "İzleyici" : "Analist";
async function users(_, current) {
  let d;
  try { d = await api("/auth/users"); }
  catch (e) { view.innerHTML = top("Kullanıcılar") + `<p class="none">${esc(e.message)}</p>`; return; }
  if (!current()) return;
  view.innerHTML = top("Kullanıcılar", "Camgöz'e giren kişiler ve rolleri. Yeni kişi ekleyebilir ya da çıkarabilirsin.") + `
  <div class="ulayout">
    <section class="card"><div class="card-head"><h2>Kişiler</h2><span class="soft">${num(d.users.length)} kişi</span></div>
      <table class="utable"><thead><tr><th>Ad</th><th>Kullanıcı adı</th><th>Rol</th><th>Eklendi</th><th></th></tr></thead><tbody>
      ${d.users.map(u => `<tr><td><b>${esc(u.name)}</b></td><td class="mono">${esc(u.username)}</td><td><select class="rolesel" data-u="${esc(u.username)}" aria-label="${esc(u.name)} rolü">${["admin","analyst","viewer"].map(r => `<option value="${r}" ${u.role===r?"selected":""}>${roleTr(r)}</option>`).join("")}</select></td><td class="soft">${day(u.created_at)}</td>
        <td class="right">${u.username === d.me.username ? '<span class="soft">sen</span>' : `<button class="link del" data-u="${esc(u.username)}">çıkar</button>`}</td></tr>`).join("")}
      </tbody></table>
    </section>
    <section class="card"><div class="card-head"><h2>Yeni kişi ekle</h2></div>
      <form id="addu" class="uform">
        <label>Ad<input id="u-name" type="text" autocomplete="off"></label>
        <label>Kullanıcı adı<input id="u-user" type="text" autocomplete="off" autocapitalize="none" spellcheck="false" required></label>
        <label>Şifre<input id="u-pass" type="password" autocomplete="new-password" required><small class="soft" style="font-weight:400">En az 8 karakter</small></label>
        <label>Rol<select id="u-role"><option value="analyst">Analist</option><option value="viewer">İzleyici</option><option value="admin">Yönetici</option></select></label>
        <p id="u-err" class="gate-err" role="alert" aria-live="polite"></p>
        <button class="btn" type="submit">Ekle</button>
      </form>
    </section>
  </div>`;
  $("#addu").onsubmit = async e => {
    e.preventDefault(); $("#u-err").textContent = "";
    try {
      await api("/auth/users", { username: $("#u-user").value.trim(), password: $("#u-pass").value, name: $("#u-name").value.trim(), role: $("#u-role").value });
      toast("Kişi eklendi"); route();
    } catch (x) { $("#u-err").textContent = x.message; }
  };
  $$(".rolesel", view).forEach(sel => sel.onchange = async () => {
    const who = sel.dataset.u, role = sel.value;
    if (who === S.me.username && role !== "admin" && !confirm("Kendi rolünü düşürüyorsun, yönetici yetkini kaybedeceksin. Emin misin?")) { route(); return; }
    try { await api(`/auth/users/${encodeURIComponent(who)}`, { role }, "PATCH"); toast("Rol güncellendi"); route(); }
    catch (x) { toast(x.message); route(); }
  });
  $$(".del", view).forEach(b => b.onclick = async () => {
    if (!confirm(`"${b.dataset.u}" kullanıcısı çıkarılsın mı? Bu geri alınamaz.`)) return;
    try { await api(`/auth/users/${encodeURIComponent(b.dataset.u)}`, undefined, "DELETE"); toast("Çıkarıldı"); route(); }
    catch (x) { toast(x.message); }
  });
}

const pages = { overview, system, alerts, sessions, events, hunt, devices, sources, rules, report, users };
let turn = 0;
async function route() {
  const [, name = "overview", arg] = location.hash.split("/");
  const page = pages[name] ? name : "overview", mine = ++turn;
  if (S.page !== page) { view.innerHTML = `<div class="loading-view"><span class="spin" role="status" aria-label="Yükleniyor"></span></div>`; scrollTo(0, 0); }
  S.page = page;
  $$("#nav a").forEach(a => a.dataset.route === page ? a.setAttribute("aria-current", "page") : a.removeAttribute("aria-current"));
  closeDrawer(); unbig(); clearCharts(); $("#tip").hidden = true;
  try { await pages[page](arg, () => mine === turn); } catch (e) { if (mine === turn) view.innerHTML = `<p class="none">${esc(e.message)}. Siyah Camgöz penceresinin açık olduğunu kontrol et.</p>`; }
}
addEventListener("hashchange", route);

/* ---------- Genel bakış ---------- */
const COUNT = ["Hiçbir", "Bir", "İki", "Üç", "Dört", "Beş", "Altı", "Yedi", "Sekiz", "Dokuz", "On"];
const has = (list, ...ids) => list.some(a => ids.includes(a.rule_id));
function verdict(cases) {
  const open = cases.filter(c => c.open), hit = open.filter(c => has(c.alerts, "CG-002", "CG-005", "CG-006")).sort((a, b) => new Date(a.first_seen) - new Date(b.first_seen));
  if (hit.length) {
    const hosts = new Set(hit.flatMap(c => c.alerts.filter(a => ["CG-002", "CG-005", "CG-006"].includes(a.rule_id)).map(a => a.host))), first = hit[0], host = first.alerts.find(a => a.id === first.lead_id).host;
    return { title: `${COUNT[hosts.size] || hosts.size} makineye girilmiş olabilir`, text: `İlk belirti ${day(first.first_seen)} saat ${hm(first.first_seen)} sularında ${host} makinesinde görüldü. Önce ona bak.`, go: first.lead_id, label: `${host} makinesini incele` };
  }
  if (open.length) return { title: "Şüpheli denemeler var", text: "Şimdilik içeri giren görünmüyor, ama aşağıdaki vakalara göz at.", go: open[0].lead_id, label: "İlk vakayı aç" };
  return { title: "Her şey sakin", text: "Bu aralıkta incelemen gereken bir vaka yok." };
}
const SLOT = (d, t) => d.range.hours > 24 ? `${day(t)} ${hm(t)}` : hm(t);
async function overview(_, current) {
  const d = await api(`/overview?hours=${S.hours}`);
  if (!current()) return;
  clearCharts();
  if (live() && !S.status.events) return hello();
  const c = d.counts, open = d.cases.filter(x => x.open), v = verdict(d.cases), active = d.hosts.filter(h => new Date(d.range.end) - new Date(h.last) < 36e5).length;
  const change = (a, b) => !d.previous.comparable ? "bu aralıkta" : !b ? "önceki dönem boş" : b < 20 ? `önceki dönem ${num(b)}` : a === b ? "önceki dönemle aynı" : `öncekine göre ${pct(Math.abs(a - b) / b * 100)} ${a > b ? "fazla" : "az"}`;
  const tac = ["Reconnaissance", "Credential Access", "Initial Access", "Privilege Escalation", "Persistence", "Lateral Movement", "Defense Evasion", "Anomaly"], sevOf = {};
  d.cases.flatMap(x => x.alerts).forEach(a => { const o = Object.keys(SEV); if (!sevOf[a.tactic] || o.indexOf(a.severity) < o.indexOf(sevOf[a.tactic])) sevOf[a.tactic] = a.severity; });
  view.innerHTML = top("Genel bakış", esc(v.title) + ". " + esc(v.text), range() + (v.go ? `<a class="btn" href="#/alerts/${v.go}">${esc(v.label)}</a>` : "")) + `
  <div class="board">
    <section class="kpis" id="t-kpi">
      <a class="kpi" href="#/events"><span>Toplam log</span><b>${num(c.events)}</b><span>${change(c.events, d.previous.events)}</span></a>
      <a class="kpi" href="#/sessions"><span>Başarılı giriş</span><b>${num(c.successes)}</b><span>${change(c.successes, d.previous.successes)}</span></a>
      <a class="kpi" href="#/sessions"><span>Başarısız giriş</span><b>${num(c.failures)}</b><span>${change(c.failures, d.previous.failures)}</span></a>
      <a class="kpi ${c.critical ? "critical" : ""}" href="#/alerts"><span>Açık alarm</span><b>${num(c.open_alerts)}</b><span>${c.critical} kritik, ${open.length} vakada</span></a>
      <a class="kpi" href="#/devices"><span>Aktif cihaz</span><b>${active}/${d.devices_total ?? d.hosts.length}</b><span>son bir saatte log gönderen</span></a>
      <a class="kpi" href="#/events"><span>Dış IP adresi</span><b>${num(c.external_ips)}</b><span>internetten gelen kaynak</span></a>
    </section>
    <section class="card c8" id="t-chart"><div class="card-head"><h2>Giriş denemeleri</h2>${TOOLS}</div><div class="chart" id="g-main" style="height:312px"></div></section>
    <section class="card c4" id="t-cases"><div class="card-head"><h2>Öncelikli vakalar</h2><a class="link" href="#/alerts">Hepsi</a></div><div class="rows">${d.cases.slice(0, 5).map(x => `<button data-lead="${x.lead_id}"><span><b>${esc(x.title)}</b><small>${esc(x.summary)}</small></span><span><span class="sev ${x.open ? x.severity : "done"}">${x.open ? SEV[x.severity] : "Kapandı"}</span><small class="mono">${hm(x.first_seen)}</small></span></button>`).join("") || `<p class="soft">Bu aralıkta vaka yok.</p>`}</div></section>
    <section class="card c12" id="t-path"><div class="card-head"><h2>Saldırı zinciri</h2><span class="soft">MITRE ATT&CK adımlarına göre alarm sayısı</span></div><ol class="path">${tac.map(t => `<li class="${d.tactics[t] ? "on " + sevOf[t] : "zero"}"><i></i><b>${d.tactics[t] || 0}</b><span>${TACTIC[t]}</span><small>${t === "Anomaly" ? "Makine öğrenmesi" : t}</small></li>`).join("")}</ol></section>
    <section class="card c4"><div class="card-head"><h2>Cihazlara göre açık alarmlar</h2>${TOOLS}</div><div class="chart" id="g-sev" style="height:236px"></div></section>
    <section class="card c4"><div class="card-head"><h2>En çok deneyen adresler</h2><span class="soft">başarısız giriş</span></div><ul class="bars">${d.top_ips.slice(0, 5).map(i => `<li class="${i.flagged ? "critical" : ""}"><span class="n"><span class="mono">${esc(i.ip)}</span><small>${i.external ? "İnternet" : "İç ağ"}, ${i.accounts} hesap denedi</small></span><span class="m"><i style="width:${i.failures / d.top_ips[0].failures * 100}%"></i></span><span>${num(i.failures)}</span></li>`).join("") || `<li class="soft">Ağdan ya da internetten deneme yok.</li>`}</ul></section>
    <section class="card c4"><div class="card-head"><h2>En çok tetiklenen kurallar</h2><a class="link" href="#/rules">Hepsi</a></div><ul class="bars">${d.rules.slice(0, 5).map(x => `<li class="${x.severity}"><span class="n">${esc(STEP[x.id] || x.title)}<small>${esc(x.id)}</small></span><span class="m"><i style="width:${x.hits / d.rules[0].hits * 100}%"></i></span><span>${x.hits}</span></li>`).join("") || `<li class="soft">Kural tetiklenmedi.</li>`}</ul></section>
    <section class="card c12" id="t-heat"><div class="card-head"><h2>Cihaz etkinliği</h2>${TOOLS}</div><div class="chart" id="g-heat" style="height:${Math.min(12, d.hosts.length) * 34 + 62}px"></div></section>
  </div>`;
  bindRange(); bindTools();
  $$("[data-lead]").forEach(b => b.onclick = () => location.hash = `#/alerts/${b.dataset.lead}`);
  const t = d.timeline, x = t.map(b => SLOT(d, b.t)), hit = b => b.alerts > 0;
  const main = draw("#g-main", { legend: { data: ["Başarısız", "Başarılı"] }, grid: { left: 4, right: 8, top: 46, bottom: 30, containLabel: true },
    tooltip: { axisPointer: { type: "shadow" } }, xAxis: { type: "category", data: x }, yAxis: { type: "value", minInterval: 1, max: v => Math.max(5, Math.ceil(v.max * 1.2)) },
    dataZoom: [{ type: "slider", height: 16, bottom: 2, borderColor: css("line"), backgroundColor: "transparent", fillerColor: css("pick"), handleStyle: { color: css("ink"), borderColor: css("ink") }, moveHandleSize: 0, showDetail: false, brushSelect: false, dataBackground: { lineStyle: { color: css("axis") }, areaStyle: { color: css("axis"), opacity: .3 } }, selectedDataBackground: { lineStyle: { color: css("soft") }, areaStyle: { color: css("soft"), opacity: .3 } } }],
    series: [{ name: "Başarılı", type: "bar", stack: "a", data: t.map(b => b.ok), itemStyle: { color: css("axis") }, barCategoryGap: "32%" }, { name: "Başarısız", type: "bar", stack: "a", data: t.map(b => b.bad), itemStyle: { color: css("fail"), borderRadius: [3, 3, 0, 0] } },
      { name: "Alarm", type: "scatter", symbol: "triangle", symbolSize: 11, symbolRotate: 180, symbolOffset: [0, -12], itemStyle: { color: css("crit") }, label: { show: true, position: "top", distance: 6, formatter: p => t[p.dataIndex].alerts, color: css("crit"), fontWeight: 700, fontSize: 11 }, data: t.map(b => hit(b) ? b.ok + b.bad : null), tooltip: { valueFormatter: () => "" }, z: 10 }] });
  main.getZr().on("click", e => {   // sadece çubuğa değil, sütunun herhangi bir yerine tıklanabilsin
    if (!main.containPixel("grid", [e.offsetX, e.offsetY])) return;
    const i = main.convertFromPixel({ xAxisIndex: 0 }, e.offsetX); if (t[i]) slotLogs(t[i].t, t[i + 1]?.t || d.range.end);
  });
  main.getZr().on("mousemove", e => main.getZr().setCursorStyle(main.containPixel("grid", [e.offsetX, e.offsetY]) ? "pointer" : "default"));
  const hs = d.hosts.filter(h => Object.values(h.severity).some(Boolean)).sort((a, b) => Object.values(a.severity).reduce((x, y) => x + y) - Object.values(b.severity).reduce((x, y) => x + y));
  if (hs.length) draw("#g-sev", { legend: { left: 0, right: "auto", itemGap: 14 }, grid: { left: 4, right: 14, top: 36, bottom: 2, containLabel: true }, tooltip: { axisPointer: { type: "shadow" } }, xAxis: { type: "value", minInterval: 1 }, yAxis: { type: "category", data: hs.map(h => h.host) },
    series: Object.entries({ critical: "crit-f", high: "high-f", medium: "mid-f", low: "low-f" }).map(([k, col]) => ({ name: SEV[k], type: "bar", stack: "a", barMaxWidth: 16, data: hs.map(h => h.severity[k]), itemStyle: { color: css(col) } })) });
  else $("#g-sev").innerHTML = `<p class="soft">Açık alarm yok.</p>`;
  const rowsH = d.hosts.slice(0, 12).reverse(), step = (new Date(d.range.end) - new Date(d.range.start)) / 24, hx = Array.from({ length: 24 }, (_, i) => SLOT(d, +new Date(d.range.start) + i * step));
  const heat = draw("#g-heat", { grid: { left: 4, right: 8, top: 4, bottom: 34, containLabel: true }, xAxis: { type: "category", data: hx }, yAxis: { type: "category", data: rowsH.map(h => h.host) },
    tooltip: { trigger: "item", formatter: p => `${rowsH[p.value[1]].host}, ${hx[p.value[0]]}\n${num(p.value[2])} log` },
    visualMap: { type: "continuous", min: 0, max: Math.max(5, ...sorted(Object.fromEntries(rowsH.flatMap((h, i) => h.slots.map((n, j) => [i + "-" + j, n])))).slice(0, 12).slice(-1).map(e => e[1])), orient: "horizontal", right: 4, bottom: 0, itemWidth: 9, itemHeight: 90, text: ["çok log", "az"], textStyle: { color: css("soft") }, inRange: { color: [css("pick"), css("soft"), css("ink")] } },
    series: [{ type: "heatmap", data: rowsH.flatMap((h, i) => h.slots.map((n, j) => [j, i, n])), itemStyle: { borderColor: css("card"), borderWidth: 3, borderRadius: 5 }, emphasis: { itemStyle: { borderColor: css("text") } } }] });
  heat.on("click", p => slotLogs(new Date(+new Date(d.range.start) + p.value[0] * step).toISOString(), new Date(+new Date(d.range.start) + (p.value[0] + 1) * step).toISOString(), rowsH[p.value[1]].host));
}
function slotLogs(since, until, host = "") { S.filter = { q: "", event_type: "", host, since, until, offset: 0 }; location.hash = "#/events"; }

/* ---------- Sistem durumu ---------- */
async function system(_, current) {
  const d = await api("/system"); if (!current()) return;
  const last = d.samples.at(-1) || { cpu: 0, ram: 0, eps: 0 }, sv = d.services;
  const W = { on: ["good", "Çalışıyor"], denied: ["high", "Yönetici izni gerekiyor"], unsupported: ["done", "Bu bilgisayarda yok"], error: ["critical", "Hata"], off: ["done", "Başlatılıyor"] };
  const row = (n, t, [c, x]) => `<div><span><b>${n}</b><small>${t}</small></span><span class="sev ${c} dot">${x}</span></div>`;
  view.innerHTML = top("Sistem durumu", "Camgöz'ün çalıştığı bu bilgisayarın gerçek değerleri. Beş saniyede bir ölçülür.") + `
  <div class="board">
    <section class="kpis" style="grid-template-columns:repeat(auto-fit,minmax(170px,1fr))">
      <div class="kpi"><span>Saniyede log (EPS)</span><b id="k-eps"></b><span>canlı kaynaklardan</span></div>
      <div class="kpi"><span>İşlemci</span><b id="k-cpu"></b><span>${d.cores} çekirdek</span></div>
      <div class="kpi"><span>Bellek</span><b id="k-ram"></b><span>${bytes(d.ram.used)} / ${bytes(d.ram.total)}</span></div>
      <div class="kpi ${d.disk.percent > 90 ? "critical" : ""}"><span>Disk</span><b>${pct(d.disk.percent)}</b><span>${bytes(d.disk.free)} boş</span></div>
      <div class="kpi"><span>Log veritabanı</span><b>${bytes(d.db_size)}</b><span>${num(d.live_events)} gerçek log</span></div>
    </section>
    <section class="card c6"><div class="card-head"><h2>İşlemci kullanımı</h2>${TOOLS}</div><div class="chart" id="s-cpu" style="height:220px"></div></section>
    <section class="card c6"><div class="card-head"><h2>Bellek kullanımı</h2>${TOOLS}</div><div class="chart" id="s-ram" style="height:220px"></div></section>
    <section class="card c6"><div class="card-head"><h2>Gelen log hızı</h2>${TOOLS}</div><div class="chart" id="s-eps" style="height:220px"></div></section>
    <section class="card c6"><div class="card-head"><h2>Servisler</h2></div><div class="rows">
      ${row("Windows günlük okuyucu", "Bu bilgisayarın güvenlik logları", W[sv.windows.state])}
      ${row("Syslog alıcısı", `Linux cihazlar, UDP ${sv.syslog.port}`, W[sv.syslog.state])}
      ${row("Tespit motoru", "Yedi kural ve makine öğrenmesi", W.on)}
      ${row("Yapay zeka analisti", esc(sv.ai.model), sv.ai.model_ready ? W.on : ["high", sv.ai.online ? "Model inmemiş" : "Ollama kapalı"])}</div></section>
  </div>`;
  bindTools();
  const line = (el, name, unit, max) => draw(el, { grid: { left: 4, right: 10, top: 12, bottom: 2, containLabel: true }, xAxis: { type: "category", boundaryGap: false, data: [] }, yAxis: { type: "value", min: 0, max, axisLabel: { formatter: v => unit + num(v) } }, tooltip: { valueFormatter: v => unit + num(v) },
    series: [{ name, type: "line", showSymbol: false, data: [], lineStyle: { color: css("ink"), width: 1.6 }, itemStyle: { color: css("ink") }, areaStyle: { color: css("ink"), opacity: .09 } }] });
  S.sys = [line("#s-cpu", "İşlemci", "%", 100), line("#s-ram", "Bellek", "%", 100), line("#s-eps", "Log/sn", "")];
  sysFill(d);
}
function sysFill(d) {
  const x = d.samples.map(s => hms(s.t)), last = d.samples.at(-1); if (!last || !$("#k-cpu")) return;
  $("#k-eps").textContent = last.eps.toLocaleString("tr-TR"); $("#k-cpu").textContent = pct(last.cpu); $("#k-ram").textContent = pct(last.ram);
  ["cpu", "ram", "eps"].forEach((k, i) => S.sys[i].setOption({ xAxis: { data: x }, series: [{ data: d.samples.map(s => s[k]) }] }));
}

/* ---------- Cihazlar ---------- */
const DEV = { Windows: '<path d="M4 6.500 11 5.500v6H4zM13 5.200l7-1v7.300h-7zM4 13h7v6l-7-1zM13 13h7v7.300l-7-1z"/>', Linux: '<rect x="3.500" y="5" width="17" height="14" rx="1.500"/><path d="m7.500 10 2.500 2-2.500 2M12.500 14.500h4"/>' };
async function devices(_, current) {
  const d = await api("/devices"); if (!current()) return;
  const st = { active: ["good", "Aktif"], quiet: ["mid", "Sessiz"], silent: ["critical", "Log gelmiyor"] };
  view.innerHTML = top("Cihazlar", "Log gönderen her cihaz ve son yedi günde gönderdiği log sayısı.", `<a class="btn" href="#/sources">Cihaz bağla</a>`) + (d.length ? `<div class="devs">${d.map((h, i) => `<section class="card dev"><div class="dev-top"><svg viewBox="0 0 24 24" aria-hidden="true">${DEV[h.kind]}</svg><div><h2><button class="link" data-host="${esc(h.host)}" title="Bu cihazın loglarını aç">${esc(h.host)}</button></h2><span class="soft">${h.kind}</span></div><span class="sev dot ${st[h.state][0] === "mid" ? "medium" : st[h.state][0]}">${st[h.state][1]}</span></div>
    <div class="chart" id="d-${i}" style="height:138px;padding:0 14px"></div><div class="dev-foot"><div><small>Log</small><b>${num(h.events)}</b></div><div><small>Başarısız</small><b>${num(h.failures)}</b></div><div class="${h.alerts ? "critical" : ""}"><small>Alarm</small><b class="${h.alerts ? "sev" : ""}">${h.alerts}</b></div><div><small>Son log</small><b>${hm(h.last)}</b></div></div></section>`).join("")}</div>` : `<p class="none">Henüz log gönderen cihaz yok.</p>`);
  $$("[data-host]").forEach(b => b.onclick = () => slotLogs("", "", b.dataset.host));
  d.forEach((h, i) => draw(`#d-${i}`, { grid: { left: 4, right: 4, top: 10, bottom: 4, containLabel: true }, tooltip: { axisPointer: { type: "shadow" } }, xAxis: { type: "category", data: h.days.map(x => { const [, m, g] = x.day.split("-"); return `${+g}.${m}`; }) }, yAxis: { type: "value", splitNumber: 2, minInterval: 1 }, series: [{ name: "Log", type: "bar", barMaxWidth: 18, data: h.days.map(x => x.n), itemStyle: { color: css("fail"), borderRadius: [2, 2, 0, 0] } }] }));
}

/* ---------- Oturum hareketleri ---------- */
async function sessions(_, current) {
  view.innerHTML = top("Oturum hareketleri", "Hangi hesap, nereden, hangi cihaza girdi ya da girmeyi denedi?") + `<div class="filters"><input class="field" id="sq" type="search" placeholder="Hesap, IP ya da cihaz" aria-label="Oturumlarda ara" style="flex:0 1 380px"></div><div id="so"></div>`;
  const load = async () => {
    const r = await api("/sessions?" + new URLSearchParams({ q: $("#sq").value })); if (!$("#so")) return;
    $("#so").innerHTML = r.length ? `<div class="card table panel"><table><thead><tr><th>Hesap</th><th>Kaynak</th><th>Cihaz</th><th>Başarılı</th><th>Başarısız</th><th>İlk</th><th>Son</th><th>Sonuç</th></tr></thead><tbody>${r.map(x => `<tr><td><b style="font-weight:550">${esc(x.user)}</b></td><td class="mono">${esc(x.src_ip || "yerel ekran")}</td><td>${esc(x.host)}</td><td class="mono">${num(x.ok)}</td><td class="mono">${num(x.bad)}</td><td class="t">${day(x.first)} ${hm(x.first)}</td><td class="t">${day(x.last)} ${hm(x.last)}</td><td>${x.ok ? x.bad >= 5 ? `<span class="sev critical">Çok denemeyle girdi</span>` : "Girdi" : `<span class="soft">Giremedi</span>`}</td></tr>`).join("")}</tbody></table></div>` : `<p class="none">${$("#sq").value ? "Bu aramaya uyan oturum yok." : "Henüz oturum kaydı yok. Girişler burada toplanır."}</p>`;
  };
  let t; $("#sq").oninput = () => { clearTimeout(t); t = setTimeout(load, 220); };
  await load();
}

/* ---------- Rapor ---------- */
async function report(_, current) {
  const d = await api(`/overview?hours=${S.hours}`); if (!current()) return;
  const c = d.counts, v = verdict(d.cases);
  const sev = { critical: 0, high: 0, medium: 0, low: 0 };
  d.hosts.forEach(h => Object.entries(h.severity || {}).forEach(([k, n]) => sev[k] = (sev[k] || 0) + n));
  const fired = new Set((d.rules || []).map(r => r.id));
  const TAC = ["Reconnaissance", "Credential Access", "Initial Access", "Privilege Escalation", "Persistence", "Lateral Movement", "Defense Evasion", "Anomaly"];
  const seenTac = TAC.some(t => d.tactics && d.tactics[t]);
  const rec = [];
  if (d.top_ips.length) rec.push(`En çok deneme yapan kaynak adreslerini (${d.top_ips.slice(0, 3).map(i => i.ip).join(", ")}) güvenlik duvarında engelleyin.`);
  if (fired.has("CG-002")) rec.push("Kaba kuvvet sonrası giriş sağlanan hesapların parolalarını sıfırlayın ve aktif oturumlarını sonlandırın; hesaplar ele geçirilmiş olabilir.");
  if (fired.has("CG-001") || fired.has("CG-003")) rec.push("Parola saldırılarına karşı hesap kilitleme politikası ve çok faktörlü kimlik doğrulama (MFA) uygulayın.");
  if (fired.has("CG-005")) rec.push("Yetkili gruplara (sudo, Domain Admins) son eklenen hesapları denetleyin ve yetkisiz olanları kaldırın.");
  if (fired.has("CG-006")) rec.push("Silinen güvenlik günlüğü için olay müdahalesi başlatın; log kayıtlarını merkezi ve değiştirilemez şekilde saklayın.");
  if (fired.has("CG-008") || fired.has("CG-009")) rec.push("Keşif/tarama yapan kaynakları izlemeye alın ve internete açık gereksiz servisleri kapatın.");
  if (fired.has("CG-010")) rec.push("Ağ içi yanal hareketi kısıtlamak için ağ bölümlendirmesi ve sunucular arası erişim denetimi uygulayın.");
  if (!rec.length) rec.push("Bu dönemde acil aksiyon gerektiren bir bulgu tespit edilmedi. Tespit kurallarını ve log kaynaklarını düzenli olarak gözden geçirin.");
  view.innerHTML = top("Güvenlik raporu", "Seçtiğin dönemin profesyonel özeti. PDF için Yazdır'a basıp hedef olarak PDF'yi seç.", range() + `<a class="btn quiet" href="/api/export/alarmlar.csv">Alarmları indir (CSV)</a><a class="btn quiet" href="/api/export/loglar.csv">Logları indir (CSV)</a><button class="btn" id="pr">Yazdır / PDF</button>`) + `
  <article class="paper report" id="t-report">
    <header class="rep-head">
      <div><div class="rep-brand">Camgöz <span>SIEM</span></div><h1>Güvenlik Raporu</h1>
        <p class="soft">${day(d.range.start)} ${hm(d.range.start)} – ${day(d.range.end)} ${hm(d.range.end)} · ${live() ? "Canlı veri" : "Demo verisi"}</p></div>
      <div class="rep-meta"><span class="soft">Oluşturulma</span><b>${day(d.range.end)} ${hm(d.range.end)}</b></div>
    </header>
    <section class="rep-exec"><h2>Yönetici Özeti</h2>
      <p><b>${esc(v.title)}.</b> ${esc(v.text)} Seçilen dönemde <b>${num(c.events)}</b> log kaydı işlendi, <b>${num(c.failures)}</b> başarısız giriş denemesi gözlendi ve <b>${num(c.open_alerts)}</b> açık alarm üretildi (<b>${num(sev.critical)}</b> kritik, <b>${num(sev.high)}</b> yüksek).${d.top_ips.length ? ` En yoğun deneme <span class="mono">${esc(d.top_ips[0].ip)}</span> adresinden geldi.` : ""}</p>
    </section>
    <section><h2>Özet Metrikler</h2>
      <div class="sum">
        <div><b>${num(c.events)}</b><span>Toplam log</span></div>
        <div><b>${num(c.successes)}</b><span>Başarılı giriş</span></div>
        <div><b>${num(c.failures)}</b><span>Başarısız giriş</span></div>
        <div><b>${d.hosts.length}</b><span>İzlenen cihaz</span></div>
        <div><b class="sev critical">${num(sev.critical)}</b><span>Kritik</span></div>
        <div><b class="sev high">${num(sev.high)}</b><span>Yüksek</span></div>
        <div><b class="sev medium">${num(sev.medium)}</b><span>Orta</span></div>
        <div><b class="sev low">${num(sev.low)}</b><span>Düşük</span></div>
      </div>
    </section>
    <section><h2>MITRE ATT&CK Kapsamı</h2>
      ${seenTac ? `<p class="soft">Bu dönemde gözlenen saldırı taktikleri (adım başına alarm sayısı):</p>
      <div class="rep-tac">${TAC.map(t => `<div class="${d.tactics[t] ? "on" : ""}"><b>${d.tactics[t] || 0}</b><span>${TACTIC[t]}</span><small>${t === "Anomaly" ? "ML" : t}</small></div>`).join("")}</div>` : "<p>Bu dönemde MITRE ATT&CK ile eşleşen bir taktik gözlenmedi.</p>"}
    </section>
    <section><h2>Tespit Edilen Vakalar</h2>${d.cases.length ? `<table><thead><tr><th>Önem</th><th>Vaka</th><th>İlk görülme</th></tr></thead><tbody>${d.cases.map(x => `<tr><td><span class="sev ${x.severity}">${SEV[x.severity]}</span></td><td><b>${esc(x.title)}</b><br>${esc(x.summary)}<br><span class="soft">${esc([...x.hosts, ...x.users, ...x.ips].join(" · "))}</span></td><td class="num">${day(x.first_seen)} ${hm(x.first_seen)}</td></tr>`).join("")}</tbody></table>` : "<p>Bu dönemde vaka oluşmadı.</p>"}</section>
    <section><h2>En Çok Saldıran Adresler</h2>${d.top_ips.length ? `<table><thead><tr><th>Kaynak IP</th><th>Başarısız deneme</th><th>Denenen hesap</th></tr></thead><tbody>${d.top_ips.map(i => `<tr><td class="mono">${esc(i.ip)}</td><td class="num">${num(i.failures)}</td><td class="num">${i.accounts}</td></tr>`).join("")}</tbody></table>` : "<p>Ağdan ya da internetten saldırı denemesi gözlenmedi.</p>"}</section>
    <section><h2>Cihaz Durumu</h2><table><thead><tr><th>Cihaz</th><th>Log</th><th>Başarısız giriş</th><th>Açık alarm</th></tr></thead><tbody>${d.hosts.map(h => `<tr><td>${esc(h.host)}</td><td class="num">${num(h.events)}</td><td class="num">${num(h.failures)}</td><td class="num">${Object.values(h.severity).reduce((a, b) => a + b, 0)}</td></tr>`).join("")}</tbody></table></section>
    <section class="rep-rec"><h2>Öneriler ve Aksiyon Maddeleri</h2><ol>${rec.map(r => `<li>${esc(r)}</li>`).join("")}</ol></section>
    <footer class="rep-foot soft">Bu rapor Camgöz SIEM tarafından otomatik üretilmiştir · Bulgular MITRE ATT&CK çerçevesine göre eşlenmiştir.</footer>
  </article>`;
  bindRange(); $("#pr").onclick = () => print();
}

function hello() {
  view.innerHTML = top("Camgöz dinliyor, henüz log gelmedi", "Bir makine bağladığında orada olan her giriş, birkaç saniye içinde bu ekrana düşer.") + `
  <div class="hello">
    <section class="card"><h2>Kendi cihazını bağla</h2><p>Bu bilgisayarın Windows loglarını aç ya da Ubuntu sanal makineni iki komutla bağla.</p><a class="btn" href="#/sources">Cihaz bağla</a></section>
    <section class="card"><h2>Önce bir örnek gör</h2><p>Demoda uydurma bir şirketin bir gecesi var. Saldırının ekranda nasıl göründüğünü oradan görebilirsin.</p><button class="btn quiet" id="to-demo">Demoya geç</button></section>
  </div>`;
  $("#to-demo").onclick = () => $("[data-mode=demo]").click();
}

/* ---------- Vakalar ---------- */
const af = { q: "", status: "" };
async function alerts(id, current) {
  const keep = $("#desk");
  if (!keep) {
    view.innerHTML = top("Vakalar", "Aynı saldırının parçası olan alarmlar tek başlık altında toplanır.") + `
    <div class="desk" id="desk"><div class="desk-list card"><div class="filters"><input class="field" id="aq" type="search" placeholder="IP, hesap ya da makine" aria-label="Alarmlarda ara" value="${esc(af.q)}" style="flex:1">
    <select class="field" id="as" aria-label="Durum"><option value="">Hepsi</option>${Object.entries(STATUS).map(([k, v]) => `<option value="${k}" ${af.status === k ? "selected" : ""}>${v}</option>`).join("")}</select></div><div id="list"></div></div><article class="card sheet" id="sheet" hidden></article></div>`;
    $("#aq").oninput = e => { af.q = e.target.value; clearTimeout(af.t); af.t = setTimeout(list, 200); };
    $("#as").onchange = e => { af.status = e.target.value; list(); };
  }
  const cases = await list();
  if (!current() || !$("#sheet")) return;
  id ||= cases[0]?.lead_id;
  if (id) await sheet(+id);
}
async function list() {
  const q = new URLSearchParams(Object.entries({ q: af.q, status: af.status }).filter(([, v]) => v));
  const cases = await api("/alerts?" + q), box = $("#list");
  if (!box) return cases;
  // Vakalar sayfası: en yeni vaka üstte (son olaya göre), açık vakalar kapananların önünde.
  const ordered = [...cases].sort((a, b) => (b.open > 0) - (a.open > 0) || (b.last_seen || "").localeCompare(a.last_seen || ""));
  box.innerHTML = ordered.map(c => `<section class="group"><h3>${esc(c.title)}</h3>${c.alerts.slice().reverse().map(a => `<button class="item ${a.severity} ${["resolved", "false_positive"].includes(a.status) ? "closed" : ""}" data-id="${a.id}"><span>${esc(STEP[a.rule_id] || a.title)}</span><time>${hm(a.first_seen)}</time><small>${esc([a.user, a.host].filter(Boolean).join(", "))}${a.status !== "new" ? `, ${STATUS[a.status].toLocaleLowerCase("tr")}` : ""}</small></button>`).join("")}</section>`).join("")
    || `<p class="none">${af.q || af.status ? "Bu filtreye uyan alarm yok." : "Henüz alarm yok. Kurallardan biri tetiklenince burada görünür."}</p>`;
  $$(".item", box).forEach(b => b.onclick = () => { history.replaceState(null, "", `#/alerts/${b.dataset.id}`); sheet(+b.dataset.id); });
  mark(); return cases;
}
function mark() { $$(".item").forEach(b => +b.dataset.id === S.alert ? b.setAttribute("aria-current", "true") : b.removeAttribute("aria-current")); }
async function sheet(id) {
  S.alert = id; mark();
  const a = await api(`/alerts/${id}`), el = $("#sheet");
  if (S.alert !== id || !el) return;
  const wasNew = a.status === "new" && S.me && S.me.role !== "viewer";
  if (wasNew) a.status = "investigating";
  el.hidden = false;
  el.innerHTML = `<div class="sheet-top"><div><span class="sev ${a.severity}">${SEV[a.severity]} önem</span><h1>${esc(a.title)}</h1></div>
    ${S.me && S.me.role === "viewer" ? `<span class="role">${STATUS[a.status]}</span>` : `<select class="field" id="st" aria-label="Alarm durumu">${Object.entries(STATUS).map(([k, v]) => `<option value="${k}" ${a.status === k ? "selected" : ""}>${v}</option>`).join("")}</select>`}</div>
    <p class="lede">${esc(a.description)}</p>
    <dl class="facts">${[["Zaman", span(a.first_seen, a.last_seen)], ["Makine", esc(a.host)], ["Hesap", esc(a.user)], ["Kaynak IP", esc(a.src_ip)], ["Yakalayan", `${a.rule_kind} ${esc(a.rule_id)}`], ["Saldırı adımı", esc(TACTIC[a.tactic] || "")], ["MITRE ATT&CK", mitre(a.technique_id)]].filter(x => x[1]).map(([k, v]) => `<div><dt>${k}</dt><dd>${v}</dd></div>`).join("")}</dl>
    <section class="part"><div class="ai" id="ai"></div></section>
    <section class="part"><div class="part-head"><h2>Kanıt olan loglar</h2><span class="soft">${num(a.evidence_events.length)} olay. Ne anlama geldiğini görmek için birine tıkla.</span></div>${table(a.evidence_events.slice(0, 60))}${a.evidence_events.length > 60 ? `<p class="soft" style="margin-top:10px">İlk 60 olay gösteriliyor.</p>` : ""}</section>`;
  const _st = $("#st"); if (_st) _st.onchange = async e => { try { await api(`/alerts/${id}`, { status: e.target.value }, "PATCH"); toast(`Durum: ${STATUS[e.target.value]}`); status(); list(); } catch (x) { toast(x.message); } };
  if (wasNew) api(`/alerts/${id}/seen`, {}).then(status).catch(() => {});
  rows(el); analysis(a, a.ai_analysis);
}
function analysis(a, r, busy) {
  const el = $("#ai"); if (!el || S.alert !== a.id) return;
  const arr = v => Array.isArray(v) ? v : [];
  el.innerHTML = `<div class="part-head" style="margin:0"><h2>${r ? "Analiz" : "Bu alarmı yapay zekaya sor"}</h2>${S.me && S.me.role === "viewer" ? "" : `<button class="btn ${r ? "quiet" : ""}" id="go" ${busy ? "disabled" : ""}>${busy ? "Analiz ediliyor" : r ? "Yeniden analiz et" : "Analiz et"}</button>`}</div>` +
    (busy ? `<p class="soft">Model bilgisayarında çalıştığı için bu biraz sürebilir.</p><div class="wait"></div>` : !r ? `<p class="soft" style="margin-top:6px">Logları okuyup ne yaşandığını ve ne yapman gerektiğini yazar. Veriler bilgisayarından çıkmaz.</p>` :
    `<p class="soft">${r.kaynak.startsWith("Yapay") ? `${esc(r.kaynak)} yazdı. Hata yapabilir, kanıtlarla karşılaştır.` : "Yapay zekaya ulaşılamadı, bu yüzden hazır müdahale kılavuzu gösteriliyor."}</p>
    <p style="margin-top:12px">${esc(r.ozet)}</p>
    ${arr(r.bilgiler).length ? `<h3>Loglardan hesaplanan bilgiler</h3><ul class="chain" style="list-style:disc">${r.bilgiler.map(x => `<li>${esc(x)}</li>`).join("")}</ul>` : ""}
    ${arr(r.saldiri_zinciri).length ? `<h3>Olayların sırası</h3><ol class="chain">${r.saldiri_zinciri.map(x => `<li>${esc(x)}</li>`).join("")}</ol>` : ""}
    ${r.etki ? `<h3>Olası etki</h3><p>${esc(r.etki)}</p>` : ""}${r.yanlis_pozitif ? `<h3>Yanlış alarm olabilir mi?</h3><p>${esc(r.yanlis_pozitif)}</p>` : ""}
    ${arr(r.aksiyonlar).length ? `<h3>Şimdi ne yapmalı?</h3><div class="todo">${r.aksiyonlar.map(x => `<label><input type="checkbox"><span>${esc(x)}</span></label>`).join("")}</div>` : ""}`);
  const _go = $("#go"); if (_go) _go.onclick = async () => { analysis(a, null, true); try { const res = await api(`/alerts/${a.id}/analyze?force=${!!r}`, {}); analysis(a, res); } catch (e) { analysis(a, r); toast(e.message); } };
}

/* ---------- Olay tablosu ve açıklama paneli ---------- */
function kindDetail(e) {
  const m = e.message || "";
  if (e.event_type === "auth_success" && m.includes(", ")) return m.split(", ").slice(1).join(", ");  // konum: "kilit ekranından"
  if (e.event_type === "auth_failure" && m.includes(", ") && m.includes(": ")) return m.split(": ").pop();  // sebep: "şifre yanlış"
  if (e.event_type === "firewall_block" && e.dst_port) return "port " + e.dst_port;  // engellenen hedef port
  return "";
}
function table(list) {
  return `<div class="table"><table><thead><tr><th>Zaman</th><th>Makine</th><th>Ne oldu?</th><th>Hesap</th><th>Kaynak</th></tr></thead><tbody>${list.map(e => `<tr class="row" data-ev="${e.id}" tabindex="0"><td class="t">${day(e.ts)} ${hms(e.ts)}</td><td>${esc(e.host)}</td><td class="kind k-${esc(e.event_type)}">${esc(KIND[e.event_type] || e.event_type)}${kindDetail(e) ? ` <span class="kind-sub">· ${esc(kindDetail(e))}</span>` : ""}</td><td>${esc(e.user)}</td><td class="num">${esc(e.src_ip || (e.event_type.startsWith("auth") ? "yerel ekran" : ""))}</td></tr>`).join("")}</tbody></table></div>`;
}
function rows(root) { $$("[data-ev]", root).forEach(r => { r.onclick = () => openEvent(+r.dataset.ev); r.onkeydown = e => { if (e.key === "Enter") openEvent(+r.dataset.ev); }; }); }
let back;
async function openEvent(id) {
  let i; try { i = await api(`/events/${id}`); } catch (e) { return toast(e.message); }
  const e = i.event, n = i.nearby, d = $("#drawer");
  if (d.hidden) back = document.activeElement;
  $("#tip").hidden = true;
  d.innerHTML = `<div class="sheet-top"><span class="kind k-${esc(e.event_type)}">${esc(KIND[e.event_type] || e.event_type)}</span><button class="btn quiet" id="x">Kapat</button></div>
    <h2>${esc(i.title)}</h2><p>${esc(i.meaning)}</p>
    <section class="part"><h3>Makinenin yazdığı ham log</h3><div class="raw code">${esc(e.raw || e.message)}</div></section>
    <section class="part"><h3>Camgöz bu satırdan ne çıkardı?</h3><table class="fields"><tbody>${i.fields.map(f => `<tr><td>${esc(f.name)}</td><td><b>${esc(f.value)}</b><br><span class="soft">${esc(f.note)}</span></td></tr>`).join("")}</tbody></table></section>
    <section class="part"><h3>Tehlikeli mi?</h3><dl class="judge"><dt >Şu durumda normal</dt><dd>${esc(i.normal)}</dd><dt class="sev critical">Şu durumda şüpheli</dt><dd>${esc(i.suspicious)}</dd><dt>Sıradaki adım</dt><dd>${esc(i.next)}</dd></dl></section>
    <section class="part"><h3>Yarım saat içinde ${esc(n.by)}</h3><p class="soft">${n.failures} başarısız, ${n.successes} başarılı giriş.</p>${table(n.events)}</section>
    ${S.me && S.me.role === "viewer" ? "" : `<section class="part ai" id="cm"><div class="part-head" style="margin:0"><h2 style="margin:0">Yapay zekanın yorumu</h2><button class="btn" id="ask">Yorumla</button></div><p class="soft">Bu olayı çevresindeki loglarla birlikte okuyup açıklar.</p></section>`}`;
  d.hidden = $("#scrim").hidden = false; d.scrollTop = 0; $("#x").onclick = closeDrawer; $("#x").focus(); rows(d);
  const _ask = $("#ask"); if (_ask) _ask.onclick = async ev => {
    const p = $("#cm p"); ev.target.disabled = true; ev.target.textContent = "Okuyor"; p.className = "soft"; p.textContent = "Model bilgisayarında çalıştığı için bu biraz sürebilir.";
    try { const r = await api(`/events/${id}/comment`, {}); p.className = ""; p.style.marginTop = "10px"; p.style.whiteSpace = "pre-line"; p.textContent = r.text; } catch (x) { p.textContent = x.message; }
    ev.target.disabled = false; ev.target.textContent = "Yeniden yorumla";
  };
}
function closeDrawer() { if ($("#drawer").hidden) return; $("#drawer").hidden = $("#scrim").hidden = true; back?.focus?.(); }
$("#scrim").onclick = () => { closeDrawer(); unbig(); };
addEventListener("keydown", e => {
  if ($("#drawer").hidden) return;
  if (e.key === "Escape") closeDrawer();
  if (e.key === "Tab") { const f = $$("button,[tabindex='0'],a", $("#drawer")); if (e.shiftKey && document.activeElement === f[0]) { e.preventDefault(); f.at(-1).focus(); } else if (!e.shiftKey && document.activeElement === f.at(-1)) { e.preventDefault(); f[0].focus(); } }
});

/* ---------- Olaylar ---------- */
async function events(_, current) {
  const f = S.filter;
  view.innerHTML = top("Tüm loglar", "Cihazların yazdığı her satır burada. Birine tıkla, ne anlama geldiğini oku.") + `
  <div class="filters"><input class="field" id="q" type="search" placeholder="Hesap, IP ya da mesajda ara" aria-label="Loglarda ara" value="${esc(f.q)}" style="flex:1 1 260px">
  <select class="field" id="ty" aria-label="Olay türü"><option value="">Bütün türler</option>${Object.entries(KIND).map(([k, v]) => `<option value="${k}" ${f.event_type === k ? "selected" : ""}>${v}</option>`).join("")}</select>
  <select class="field" id="ho" aria-label="Makine"><option value="">Bütün makineler</option>${S.status.hosts.map(h => `<option ${f.host === h ? "selected" : ""}>${esc(h)}</option>`).join("")}</select>${f.since ? `<button class="btn quiet" id="clr">${day(f.since)} ${hm(f.since)} ile ${hm(f.until)} arası. Kaldır</button>` : ""}</div><div id="out"></div>`;
  if ($("#clr")) $("#clr").onclick = () => { f.since = f.until = ""; f.offset = 0; route(); };
  let t; const go = () => { f.offset = 0; loadEvents(); };
  $("#q").oninput = e => { clearTimeout(t); t = setTimeout(() => { f.q = e.target.value; go(); }, 220); };
  $("#ty").onchange = e => { f.event_type = e.target.value; go(); }; $("#ho").onchange = e => { f.host = e.target.value; go(); };
  await loadEvents();
}
async function loadEvents() {
  const f = S.filter, r = await api("/events?" + new URLSearchParams({ ...Object.fromEntries(Object.entries(f).filter(([, v]) => v)), limit: 100 })), out = $("#out");
  if (!out) return;
  out.innerHTML = r.rows.length ? `<div class="card panel">${table(r.rows)}</div>` + `<div class="more"><span>${num(r.total)} logdan ${num(f.offset + 1)} ile ${num(Math.min(f.offset + 100, r.total))} arası</span><span><button class="btn quiet" id="pv" ${f.offset ? "" : "hidden"}>Daha yeni</button> <button class="btn quiet" id="nx" ${f.offset + 100 < r.total ? "" : "hidden"}>Daha eski</button></span></div>` : `<p class="none">${f.q || f.event_type || f.host || f.since ? "Bu filtreye uyan log yok." : `Henüz log gelmedi. <a href="#/sources">Bir kaynak bağla</a>.`}</p>`;
  rows(out);
  if ($("#pv")) { $("#pv").onclick = () => { f.offset = Math.max(0, f.offset - 100); loadEvents(); scrollTo(0, 0); }; $("#nx").onclick = () => { f.offset += 100; loadEvents(); scrollTo(0, 0); }; }
}

/* ---------- Loglara sor ---------- */
async function hunt(_, current) {
  const presets = await api("/hunt/presets"); if (!current()) return;
  view.innerHTML = top("Yapay zekaya sor", "Merak ettiğini Türkçe yaz, yapay zeka cevabı loglarda arasın. Örneğin: Dün gece hangi hesaplar sunuculara girdi?") + `
  <form class="ask" id="hf"><input class="field" id="hq" autocomplete="off" aria-label="Soru" placeholder="En çok hangi kullanıcı adı denenmiş?"><button class="btn" id="hb">Sor</button></form>
  <div class="tries">${presets.map(p => `<button class="btn quiet" data-p="${esc(p)}">${esc(p)}</button>`).join("")}</div><div id="ho"></div>`;
  const run = async q => {
    if (!q.trim()) return $("#hq").focus();
    $("#hq").value = q; $("#hb").disabled = true; $("#ho").innerHTML = `<div class="wait"></div>`;
    let r; try { r = await api("/hunt", { question: q }); } catch (e) { r = { error: e.message }; }
    if (!$("#ho")) return; $("#hb").disabled = false;
    $("#ho").innerHTML = (r.error ? `<p>${esc(r.error)}</p>` : `<h2>${esc(r.aciklama || "Sonuç")}</h2>`) + (r.sql ? `<div class="sql code">${esc(r.sql)}</div>` : "") +
      (r.rows ? (r.rows.length ? `<div class="card table panel"><table><thead><tr>${r.columns.map(c => `<th>${esc(c.replaceAll("_", " "))}</th>`).join("")}</tr></thead><tbody>${r.rows.map(w => `<tr>${w.map(v => `<td class="num">${typeof v === "string" && /^\d{4}-\d\d-\d\dT/.test(v) ? `${day(v)} ${hms(v)}` : esc(v)}</td>`).join("")}</tr>`).join("")}</tbody></table></div>` : `<p class="none">Bu soruya uyan kayıt yok.</p>`) : "");
  };
  $("#hf").onsubmit = e => { e.preventDefault(); run($("#hq").value); };
  $$("[data-p]").forEach(b => b.onclick = () => run(b.dataset.p));
}

/* ---------- Kaynaklar ---------- */
const NETS = { "10.0.2.2": "VirtualBox, NAT (varsayılan)", "192.168.56.1": "VirtualBox, Host-only", "BILGISAYARININ_IP_ADRESI": "Köprü (Bridged) ya da VMware" };
let net = "10.0.2.2";
async function sources(_, current) {
  const d = await api("/sources"); if (!current()) return;
  const w = { on: ["good", "Dinleniyor"], denied: ["high", "İzin gerekiyor"], unsupported: ["done", "Bu bilgisayar Windows değil"], error: ["critical", "Hata"], off: ["done", "Başlatılıyor"] }[d.windows.state];
  const cmd = (c, id) => `<div class="cmd"><code id="${id}">${esc(c)}</code><button class="link" data-copy="${id}">Kopyala</button></div>`;
  const conf = `echo 'auth,authpriv.* @${net}:${d.syslog.port}' | sudo tee /etc/rsyslog.d/90-camgoz.conf`;
  view.innerHTML = top("Cihaz bağla", "Bu bilgisayarı ve sanal makinelerini buradan bağlarsın. Bu sayfa demo açıkken de gerçek cihazlarını gösterir.") + `
  <section style="margin:0 0 16px" id="mach">${machines(d)}</section>
  <section class="card source"><div class="part-head" style="margin:0"><h2>Bu bilgisayar (Windows)</h2><span class="sev ${w[0]}" id="ws">${w[1]}</span></div>
    ${d.windows.state === "denied" ? `<p>Windows, güvenlik günlüğünü yalnızca yöneticilere gösterir. Siyah Camgöz penceresini kapat, <b>baslat.bat</b> dosyasına sağ tıkla ve <b>Yönetici olarak çalıştır</b>'ı seç.</p>` : d.windows.state === "on" ? `<p>Bu bilgisayardaki girişler birkaç saniyede bir okunuyor. Denemek için komut istemine şunu yaz ve şifre olarak rastgele bir şey gir:</p>${cmd("runas /user:deneme cmd", "c0")}<p>Tüm loglar sayfasında 4625 kodlu bir "Giriş başarısız" görmelisin.</p>` : `<p>${esc(d.windows.detail) || "Güvenlik günlüğü bu bilgisayarda okunamıyor."}</p>`}</section>
  <section class="card source"><div class="part-head" style="margin:0"><h2>Linux sanal makine bağla</h2><span class="sev ${d.syslog.state === "on" ? "good" : "critical"}">${d.syslog.state === "on" ? `${d.syslog.port} portu dinleniyor` : "Port açılamadı"}</span></div>
    <p>${d.syslog.state === "error" ? esc(d.syslog.detail) : "Ubuntu, loglarını rsyslog adlı bir programla tutar. Ona giriş loglarının bir kopyasını Camgöz'e göndermesini söyleyeceğiz."}</p>
    <ol class="todo-steps">
      <li><h3>Sanal makinenin ağ türünü seç</h3><p class="soft">VirtualBox'ta makinenin Ayarlar, Ağ bölümünde yazar.</p><select class="field" id="net" aria-label="Ağ türü" style="margin-top:8px">${Object.entries(NETS).map(([k, v]) => `<option value="${k}" ${k === net ? "selected" : ""}>${v}</option>`).join("")}</select>${net.startsWith("B") ? `<p class="soft" style="margin-top:8px">Windows'ta komut istemine ipconfig yaz. IPv4 adresini aşağıdaki komutta BILGISAYARININ_IP_ADRESI yerine koy.</p>` : ""}</li>
      <li><h3>Ubuntu'da terminali açıp bunu çalıştır</h3>${cmd(conf, "c1")}
        <table class="words"><tbody><tr><td>auth,authpriv.*</td><td>Sadece giriş ve yetki logları</td></tr><tr><td>@</td><td>UDP ile gönder</td></tr><tr><td>${esc(net)}</td><td>Sanal makinenin gözünden senin bilgisayarın</td></tr><tr><td>:${d.syslog.port}</td><td>Camgöz'ün dinlediği kapı</td></tr><tr><td>sudo tee</td><td>Satırı yönetici yetkisiyle dosyaya yaz</td></tr></tbody></table></li>
      <li><h3>rsyslog'u yeniden başlat ve deneme gönder</h3>${cmd("sudo systemctl restart rsyslog && logger -p auth.info 'camgoz deneme'", "c2")}<p class="soft">Birkaç saniye içinde makinen bu sayfanın üstünde görünür. Görünmezse Windows Güvenlik Duvarı'nın Python için sorduğu izne "Özel ağlar" seçiliyken onay verdiğinden emin ol.</p></li>
    </ol></section>`;
  $("#net").onchange = e => { net = e.target.value; const y = scrollY; route().then(() => scrollTo(0, y)); };
  $$("[data-copy]").forEach(b => b.onclick = async () => { await navigator.clipboard.writeText($("#" + b.dataset.copy).textContent); toast("Kopyalandı"); });
  S.win = d.windows.state;
}
const machines = d => d.machines.length ? `<div class="card table panel"><table><thead><tr><th>Cihaz</th><th>Tür</th><th>Kaydedilen olay</th><th>Son log</th></tr></thead><tbody>${d.machines.map(m => `<tr><td><b>${esc(m.host)}</b></td><td>${m.kind}</td><td class="num">${num(m.events)}</td><td class="num">${m.last ? `${day(m.last)} ${hms(m.last)}` : ""}</td></tr>`).join("")}</tbody></table></div>` : `<p class="soft">Henüz bağlı cihaz yok.</p>`;

/* ---------- Kurallar ---------- */
async function rules(_, current) {
  const r = await api("/rules"); if (!current()) return;
  view.innerHTML = top("Tespit kuralları", "Alarm kararını bu kurallar verir. Yapay zeka yalnızca alarmı açıklar, alarm üretmez.") + `<div class="card table panel"><table><thead><tr><th>Kural</th><th>Ne yakalar?</th><th>Önem</th><th>Saldırı adımı</th><th>MITRE ATT&CK</th><th>Kaç kez</th></tr></thead><tbody>${r.map(x => `<tr><td>${esc(x.id)}</td><td><b>${esc(x.title)}</b></td><td>${SEV[x.severity] ? `<span class="sev ${x.severity}">${SEV[x.severity]}</span>` : "Skora göre"}</td><td>${esc(TACTIC[x.tactic] || x.tactic)}</td><td>${mitre(x.technique_id)} <span class="soft">${esc(x.technique)}</span></td><td class="num">${x.hits}</td></tr>`).join("")}</tbody></table></div>`;
}

/* ---------- tanıtım turu ---------- */
const TOUR = [
  ["#/overview", "#t-kpi", "Bir bakışta durum", "Kaç log geldi, kaç giriş başarısız, kaç alarm açık? Kutuların her biri ilgili sayfayı açar."],
  ["#/overview", "#t-chart", "Giriş denemeleri", "Gri başarılı, beyaz başarısız girişler. Kırmızı işaretler alarmın başladığı an. Bir sütuna tıklarsan o anın logları açılır."],
  ["#/overview", "#t-cases", "Neye bakmalısın?", "Aynı saldırıya ait alarmlar tek vakada toplanır. En ciddi olan üstte durur."],
  ["#/overview", "#t-path", "Saldırgan nereye kadar geldi?", "Soldan sağa bir saldırının tipik adımları. Renkli olanlarda alarm var."],
  ["#/system", "#view .kpis", "Sistem durumu", "Camgöz'ün çalıştığı bilgisayarın işlemcisi, belleği, diski ve saniyede gelen log sayısı. Bunlar demoda da gerçek."],
  ["#/alerts", "#sheet", "Vaka inceleme", "Solda saldırının adımları, sağda seçtiğin adımın açıklaması ve kanıt logları var."],
  ["#/alerts", "#ai", "Yapay zeka analisti", "Logları okuyup ne yaşandığını ve ne yapman gerektiğini yazar. Bilgisayarında çalışır, loglar dışarı çıkmaz."],
  ["#/sessions", "#so", "Oturum hareketleri", "Hangi hesap nereden girmiş? Çok denemeyle giren hesaplar kırmızı yazılır."],
  ["#/events", "#out", "Tüm loglar", "Ham kayıtlar. Bir satıra tıklarsan ne anlama geldiğini anlatır."],
  ["#/hunt", "#hf", "Yapay zekaya sor", "Türkçe soru yazarsın, yapay zeka cevabı loglarda arar."],
  ["#/devices", ".devs", "Cihazlar", "Log gönderen her cihaz ve son yedi günü. Bir cihaz susarsa burada görürsün."],
  ["#/sources", "#mach", "Cihaz bağla", "Kendi Windows'unu ve sanal makinelerini buradan ekleyeceksin. Teste buradan başlayacağız."],
  ["#/report", "#t-report", "Güvenlik raporu", "Dönemin özeti. PDF olarak kaydedebilir, logları Excel'e indirebilirsin."],
  ["#/overview", "#mode", "Demo ve canlı", "Şu an demodasın. Kendi loglarına geçmek için Canlı'ya bas. İki veri birbirine karışmaz."],
];
async function tour(i) {
  const box = $("#tour"); $$(".lit").forEach(e => e.classList.remove("lit"));
  if (i < 0 || i >= TOUR.length) { box.hidden = true; S.tour = null; return; }
  S.tour = i;
  const [page, target, title, text] = TOUR[i];
  if ((location.hash.split("/")[1] || "overview") !== page.slice(2)) location.hash = page;
  for (let n = 0; n < 40 && (!$(target) || $(target).hidden || S.page !== page.slice(2)); n++) await new Promise(f => setTimeout(f, 75));
  if (S.tour !== i) return;
  const el = $(target); if (el) { el.classList.add("lit"); el.scrollIntoView({ block: el.offsetHeight > innerHeight * .6 ? "start" : "center" }); }
  box.innerHTML = `<h2>${title}</h2><p>${text}</p><div>${i ? `<button class="btn quiet" id="tb">Geri</button>` : ""}<button class="btn" id="tn">${i === TOUR.length - 1 ? "Bitir" : "Devam"}</button><span class="num">${i + 1} / ${TOUR.length}</span><button class="link" id="tx">Kapat</button></div>`;
  box.hidden = false; box.style.right = box.style.left = "";
  if (el) { const a = el.getBoundingClientRect(), b = box.getBoundingClientRect(); if (a.width < 700 && a.right > b.left && a.bottom > b.top) { box.style.right = "auto"; box.style.left = "244px"; } }
  $("#tn").onclick = () => tour(i + 1); $("#tx").onclick = () => tour(-1); if (i) $("#tb").onclick = () => tour(i - 1); $("#tn").focus({ preventScroll: true });
}
$("#tour-go").onclick = async () => {
  if (S.status?.mode !== "demo") { try { await api("/mode", { mode: "demo" }); await status(); } catch (e) { return toast(e.message); } }
  S.hours = 24; if (S.page === "overview") await route();
  tour(0);
};

/* ---------- canlı kritik alarm uyarısı ---------- */
// Yumuşak ama bol çalan çan dizisi: sert kare dalga değil, iki nota arası sinüs çanı.
// Uzun, iç içe geçen inişlerle nazik durur. kritik: 8 nota; yüksek: 6.
function alarmSound(level) {
  try {
    const AC = window.AudioContext || window.webkitAudioContext; if (!AC) return;
    const ctx = new AC(), t0 = ctx.currentTime;
    const notes = level === "critical" ? 8 : 6, gap = 0.22;
    const peak = level === "critical" ? 0.34 : 0.28;
    const seq = [784, 587];                                 // yumuşak iki nota (G5–D5) arası
    for (let i = 0; i < notes; i++) {
      const t = t0 + i * gap, f = seq[i % seq.length];
      const env = ctx.createGain();
      env.gain.setValueAtTime(0.0001, t);
      env.gain.exponentialRampToValueAtTime(peak, t + 0.03);   // yumuşak giriş
      env.gain.exponentialRampToValueAtTime(0.0001, t + 0.3);  // uzun, nazik iniş (bir sonrakiyle iç içe geçer)
      env.connect(ctx.destination);
      const o = ctx.createOscillator(); o.type = "sine"; o.frequency.value = f;
      const o2 = ctx.createOscillator(); o2.type = "triangle"; o2.frequency.value = f * 2;  // kısık üst oktav: parlaklık
      const g2 = ctx.createGain(); g2.gain.value = 0.18;
      o.connect(env); o2.connect(g2).connect(env);
      o.start(t); o.stop(t + 0.32); o2.start(t); o2.stop(t + 0.32);
    }
    setTimeout(() => ctx.close(), notes * gap * 1000 + 600);
  } catch {}
}
function closeAlarm() {
  const el = $("#alarm"); if (!el || el.hidden) return;
  el.classList.remove("show");
  setTimeout(() => { el.hidden = true; el.innerHTML = ""; }, 240);
}
function bigAlarm(level, n, info) {
  const el = $("#alarm"); if (!el) return;
  const wasOpen = !el.hidden, crit = level === "critical", tip = crit ? "kritik" : "yüksek önemli";
  el.dataset.level = level;
  const detail = info && info.severity === level
    ? `<div class="alarm-detail"><b>${esc(info.title)}</b><span>${esc(info.host || "")}${info.rule_id ? " · " + esc(info.rule_id) : ""}</span></div>` : "";
  const link = info && info.id ? `#/alerts/${info.id}` : "#/alerts";
  el.innerHTML = `<div class="alarm-card" role="alertdialog" aria-modal="true" aria-labelledby="alarm-head">
    <div class="alarm-glyph"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M12 3 2 20h20L12 3Z"/><path d="M12 10v4"/><circle cx="12" cy="17" r=".7" fill="currentColor" stroke="none"/></svg></div>
    <span class="alarm-kind">${crit ? "KRİTİK ALARM" : "YÜKSEK ÖNEM"}</span>
    <h2 class="alarm-head" id="alarm-head">${n > 1 ? `${n} yeni ${tip} olay tespit edildi` : `Yeni bir ${tip} olay tespit edildi`}</h2>
    ${detail}
    <p class="alarm-sub">Bir saldırı sürüyor olabilir — hemen incele.</p>
    <div class="alarm-acts"><a class="btn" href="${link}" id="alarm-go">Vakayı incele</a><button class="btn quiet" id="alarm-ok">Tamam</button></div>
  </div>`;
  el.hidden = false; requestAnimationFrame(() => el.classList.add("show"));
  $("#alarm-ok").onclick = closeAlarm;
  $("#alarm-go").onclick = closeAlarm;
  el.onclick = e => { if (e.target === el) closeAlarm(); };   // dışına tıklayınca kapansın
  if (!wasOpen) { alarmSound(level); setTimeout(() => $("#alarm-ok")?.focus(), 120); }
}

/* ---------- canlı yenileme ---------- */
async function tick() {
  try {
    const s = await status(), sig = [s.mode, s.events, s.open_alerts].join(), changed = S.seen && sig !== S.seen; S.seen = sig;
    // Canlı modda kritik ya da yüksek alarm sayısı arttıysa ekranda ciddi uyarı göster + ses çal.
    // Kritik önceliklidir. İlk yoklamada S.crit null olur, taban değer kurulur (yanlış alarm olmaz).
    if (s.mode === "live") {
      if (S.crit != null) {
        if (s.critical > S.crit) bigAlarm("critical", s.critical - S.crit, s.top_alert);
        else if (s.high > S.hi) bigAlarm("high", s.high - S.hi, s.top_alert);
      }
      S.crit = s.critical; S.hi = s.high;
    } else { S.crit = null; S.hi = null; }
    if (S.page === "sources") { const d = await api("/sources"); if (S.page === "sources" && $("#mach")) { if (d.windows.state !== S.win) route(); else $("#mach").innerHTML = machines(d); } }
    else if (S.page === "system") { const d = await api("/system"); if (S.page === "system") sysFill(d); }
    else if (changed && s.mode === "live" && $("#drawer").hidden && !$(".card.big")) {
      if (S.page === "overview") route(); else if (S.page === "alerts") list(); else if (S.page === "events" && !S.filter.offset) loadEvents();
    }
  } catch { $("#ai-state").textContent = "Camgöz kapandı. baslat.bat ile yeniden aç."; }
}
let appStarted = false;

function showUser(u) {
  S.me = u; document.documentElement.dataset.role = u.role;
  const el = $("#whoami"); if (!el) return;
  const ava = esc(((u.name || u.username || "?").trim()[0] || "?").toLocaleUpperCase("tr"));
  el.innerHTML = `<button class="who-btn" id="who-btn" aria-haspopup="true" aria-expanded="false"><span class="who"><b>${esc(u.name)}</b><small>${roleTr(u.role)}</small></span><svg class="who-cv" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg></button>
    <div class="who-menu" id="who-menu" hidden>
      <div class="who-info"><span class="who-ava">${ava}</span><div class="who-id"><b>${esc(u.name)}</b><small>${esc(u.username)}</small></div></div>
      <div class="who-row"><span>Rol</span><span class="role ${u.role}">${roleTr(u.role)}</span></div>
      <button class="who-logout" id="logout"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="M14 5h4a1 1 0 0 1 1 1v12a1 1 0 0 1-1 1h-4M10 8l-4 4 4 4M5.500 12H15"/></svg>Çıkış yap</button>
    </div>`;
  $("#who-btn").onclick = () => { const m = $("#who-menu"); m.hidden = !m.hidden; $("#who-btn").setAttribute("aria-expanded", String(!m.hidden)); };
  $("#logout").onclick = async () => { try { await api("/auth/logout", {}); } catch {} gate(); };
}
function closeWho() { const m = $("#who-menu"); if (m && !m.hidden) { m.hidden = true; $("#who-btn")?.setAttribute("aria-expanded", "false"); } }
document.addEventListener("click", e => { if (!e.target.closest("#whoami")) closeWho(); });

function showGate(needsSetup) {
  $("#gate-title").textContent = needsSetup ? "Yönetici hesabı oluştur" : "Giriş yap";
  $("#gate-sub").textContent = needsSetup
    ? "Camgöz'ü ilk kez açıyorsun. Oluşturduğun ilk hesap yöneticidir."
    : "Devam etmek için giriş yap.";
  $("#gate-name-l").hidden = !needsSetup;
  $("#gate-btn").textContent = needsSetup ? "Oluştur ve gir" : "Giriş yap";
  $("#gate-pass").autocomplete = needsSetup ? "new-password" : "current-password";
  $("#gate").dataset.mode = needsSetup ? "setup" : "login";
  $("#gate-err").textContent = "";
  $("#gate").hidden = false;
  setTimeout(() => $("#gate-user").focus(), 60);
}

async function gate() {
  let s;
  try { s = await fetch("/api/auth/status").then(r => r.json()); } catch { return; }
  const g = $("#gate");
  if (s.user) {
    g.hidden = true;
    showUser(s.user);
    if (!appStarted) { appStarted = true; status().catch(() => {}).then(route); setInterval(tick, 4000); }
  } else if (g.hidden) {
    showGate(s.needs_setup);
  }
}

$("#gate-form").addEventListener("submit", async e => {
  e.preventDefault();
  const setup = $("#gate").dataset.mode === "setup";
  const body = { username: $("#gate-user").value.trim(), password: $("#gate-pass").value };
  if (setup) body.name = $("#gate-name").value.trim();
  const btn = $("#gate-btn"); btn.disabled = true; $("#gate-err").textContent = "";
  try {
    await api(setup ? "/auth/setup" : "/auth/login", body);
    $("#gate-pass").value = "";
    gate();
  } catch (x) {
    $("#gate-err").textContent = x.message;
  } finally { btn.disabled = false; }
});

gate();
})();
