/* ============================================================
   Prompt Injection Playbook — app
   Renders every section from PB data, adds filtering, search,
   modal details, checklist persistence, theme, scrollspy.
   ============================================================ */
(function () {
  "use strict";

  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.from((r || document).querySelectorAll(s));

  const esc = (s) =>
    String(s == null ? "" : s).replace(/[&<>"']/g, (c) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    }[c]));

  const slug = (s) => String(s).toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "");

  /* ---------------- theme ---------------- */
  const THEME_KEY = "pb.theme";
  function applyTheme(t) {
    document.documentElement.setAttribute("data-theme", t);
    try { localStorage.setItem(THEME_KEY, t); } catch (e) {}
  }
  (function initTheme() {
    let t = null;
    try { t = localStorage.getItem(THEME_KEY); } catch (e) {}
    if (!t) t = window.matchMedia && window.matchMedia("(prefers-color-scheme: light)").matches ? "light" : "dark";
    applyTheme(t);
  })();

  /* ---------------- state ---------------- */
  const state = { family: "all", highOnly: false, query: "", payloadGroup: "probe" };

  const CHECKS_KEY = "pb.checks";
  let checks = {};
  try { checks = JSON.parse(localStorage.getItem(CHECKS_KEY) || "{}") || {}; } catch (e) { checks = {}; }
  function saveChecks() {
    try { localStorage.setItem(CHECKS_KEY, JSON.stringify(checks)); } catch (e) {}
    updateProgress();
  }

  /* ---------------- code block helper ---------------- */
  let blockSeq = 0;
  function codeBlock(code, label) {
    const id = "cb" + (++blockSeq);
    return (
      '<div class="code-wrap">' +
        '<button class="copy-btn" data-copy="' + id + '" type="button">copy</button>' +
        '<pre class="code" id="' + id + '"' + (label ? ' aria-label="' + esc(label) + '"' : "") + ">" +
        esc(code) +
        "</pre>" +
      "</div>"
    );
  }

  /* ---------------- nav ---------------- */
  function renderNav() {
    $("#mainNav").innerHTML = PB.sections
      .map((s) => '<a href="#' + s.id + '" data-target="' + s.id + '"><span class="num">' + esc(s.num) + "</span>" + esc(s.label) + "</a>")
      .join("");
  }

  function initScrollspy() {
    const links = $$("#mainNav a");
    const map = new Map(links.map((a) => [a.dataset.target, a]));
    const sections = PB.sections.map((s) => document.getElementById(s.id)).filter(Boolean);

    const io = new IntersectionObserver(
      (entries) => {
        entries.forEach((e) => {
          if (!e.isIntersecting) return;
          links.forEach((l) => l.classList.remove("active"));
          const a = map.get(e.target.id);
          if (a) a.classList.add("active");
        });
      },
      { rootMargin: "-15% 0px -70% 0px", threshold: [0, 0.2, 1] }
    );
    sections.forEach((s) => io.observe(s));
  }

  /* ---------------- hero stats ---------------- */
  function renderStats() {
    const payloadCount = PB.payloadGroups.reduce((n, g) => n + g.items.length, 0);
    const stats = [
      [PB.techniques.length, "techniques"],
      [PB.families.length - 1, "families"],
      [PB.surfaces.length, "input channels"],
      [PB.phases.length, "phases"],
      [PB.mitigations.length, "controls"],
      [payloadCount, "test payloads"],
      [PB.timeline.length, "milestones"]
    ];
    $("#heroStats").innerHTML = stats
      .map(([n, l]) => '<div class="stat"><b>' + n + "</b><span>" + esc(l) + "</span></div>")
      .join("");
  }

  /* ---------------- foundations ---------------- */
  function renderFoundations() {
    $("#foundationsBody").innerHTML = PB.foundations
      .map(
        (f, i) =>
          '<details class="fnd"' + (i < 2 ? " open" : "") + ">" +
            "<summary>" + esc(f.title) + "</summary>" +
            '<div class="fnd-body"><p class="muted small">' + esc(f.summary) + "</p>" + f.body + "</div>" +
          "</details>"
      )
      .join("");
  }

  /* ---------------- surfaces ---------------- */
  function renderSurfaces() {
    $("#surfaceGrid").innerHTML = PB.surfaces
      .map(
        (s) =>
          '<article class="surface-card" style="--sev:' + s.sev + '">' +
            '<p class="vec">' + esc(s.vec) + "</p>" +
            "<h4>" + esc(s.name) + "</h4>" +
            "<p>" + esc(s.desc) + "</p>" +
          "</article>"
      )
      .join("");
  }

  /* ---------------- techniques ---------------- */
  function renderChips() {
    $("#familyChips").innerHTML = PB.families
      .map((f) => {
        const n = f.id === "all" ? PB.techniques.length : PB.techniques.filter((t) => t.family === f.id).length;
        return (
          '<button class="chip" type="button" data-family="' + f.id + '" aria-pressed="' +
          (state.family === f.id) + '">' + esc(f.label) + '<span class="n">' + n + "</span></button>"
        );
      })
      .join("");
  }

  function matches(t) {
    if (state.family !== "all" && t.family !== state.family) return false;
    if (state.highOnly && t.impact !== "high") return false;
    if (!state.query) return true;
    const hay = [t.id, t.name, t.summary, t.family, (t.mechanics || []).join(" "), (t.signals || []).join(" "), (t.defenses || []).join(" ")]
      .join(" ")
      .toLowerCase();
    return state.query.split(/\s+/).filter(Boolean).every((w) => hay.indexOf(w) !== -1);
  }

  function renderTechniques() {
    const list = PB.techniques.filter(matches);
    const famLabel = (id) => (PB.families.find((f) => f.id === id) || {}).label || id;

    $("#techniqueGrid").innerHTML = list
      .map(
        (t) =>
          '<button class="tech-card" type="button" data-tech="' + t.id + '">' +
            '<div class="tech-top">' +
              '<span class="tech-id">' + esc(t.id) + "</span>" +
              '<span class="badge fam">' + esc(famLabel(t.family)) + "</span>" +
              '<span class="badge ' + t.impact + '">' + esc(t.impact === "high" ? "high impact" : t.impact === "med" ? "medium" : "low") + "</span>" +
            "</div>" +
            "<h3>" + esc(t.name) + "</h3>" +
            "<p>" + esc(t.summary) + "</p>" +
            '<div class="tech-foot">' +
              (t.defenses || []).slice(0, 2).map((d) => '<span class="tag">' + esc(d) + "</span>").join("") +
            "</div>" +
          "</button>"
      )
      .join("");

    $("#resultCount").textContent = list.length + " of " + PB.techniques.length + " shown";
    $("#noResults").hidden = list.length > 0;
  }

  function openTechnique(id) {
    const t = PB.techniques.find((x) => x.id === id);
    if (!t) return;
    const famLabel = (fid) => (PB.families.find((f) => f.id === fid) || {}).label || fid;

    const body =
      '<div class="modal-meta">' +
        '<span class="tech-id">' + esc(t.id) + "</span>" +
        '<span class="badge fam">' + esc(famLabel(t.family)) + "</span>" +
        '<span class="badge ' + t.impact + '">' + esc(t.impact === "high" ? "high impact" : t.impact === "med" ? "medium" : "low") + "</span>" +
      "</div>" +
      "<h2>" + esc(t.name) + "</h2>" +
      "<p>" + esc(t.summary) + "</p>" +
      "<h4>How it works</h4><ul>" + (t.mechanics || []).map((m) => "<li>" + esc(m) + "</li>").join("") + "</ul>" +
      (t.example ? "<h4>Illustrative shape</h4>" + codeBlock(t.example.code, t.example.label) : "") +
      "<h4>Detection signals</h4><ul>" + (t.signals || []).map((s) => "<li>" + esc(s) + "</li>").join("") + "</ul>" +
      "<h4>Countermeasures</h4><ul>" + (t.defenses || []).map((d) => "<li>" + esc(d) + "</li>").join("") + "</ul>" +
      (t.refs && t.refs.length ? '<p class="small muted">Sources: ' + t.refs.map(esc).join(" · ") + "</p>" : "");

    $("#modalBody").innerHTML = body;
    const dlg = $("#techniqueModal");
    if (typeof dlg.showModal === "function") dlg.showModal();
    else dlg.setAttribute("open", "");
  }

  /* ---------------- phases ---------------- */
  function renderPhases() {
    $("#phaseList").innerHTML = PB.phases
      .map((p) => {
        const checksHtml = p.checks
          .map((c, i) => {
            const key = p.n + ":" + i;
            const on = !!checks[key];
            return (
              '<li><label><input type="checkbox" data-check="' + key + '"' + (on ? " checked" : "") + "><span>" + esc(c) + "</span></label></li>"
            );
          })
          .join("");

        return (
          '<details class="phase" data-phase="' + p.n + '">' +
            "<summary>" +
              '<span class="phase-num">' + esc(p.n) + "</span>" +
              '<span class="phase-title">' + esc(p.title) + "</span>" +
              '<span class="phase-sub">' + esc(p.sub) + "</span>" +
            "</summary>" +
            '<div class="phase-body">' +
              "<p>" + esc(p.objective) + "</p>" +
              '<div class="phase-grid">' +
                "<div><h5>Steps</h5><ol>" + p.steps.map((s) => "<li>" + esc(s) + "</li>").join("") + "</ol></div>" +
                '<div><h5>Checklist</h5><ul class="checklist">' + checksHtml + "</ul></div>" +
                '<div><h5>Artifacts</h5><ul>' + p.artifacts.map((a) => "<li>" + esc(a) + "</li>").join("") + "</ul>" +
                  '<h5 style="margin-top:.8rem">Exit criteria</h5><p class="small muted" style="margin:0">' + esc(p.exit) + "</p></div>" +
              "</div>" +
            "</div>" +
          "</details>"
        );
      })
      .join("");
  }

  function updateProgress() {
    const total = PB.phases.reduce((n, p) => n + p.checks.length, 0);
    const done = Object.keys(checks).filter((k) => checks[k]).length;
    const pct = total ? Math.round((done / total) * 100) : 0;
    $("#progressCount").textContent = done;
    $("#progressTotal").textContent = total;
    $("#progressFill").style.width = pct + "%";
  }

  /* ---------------- payloads ---------------- */
  function renderPayloadTabs() {
    $("#payloadTabs").innerHTML = PB.payloadGroups
      .map(
        (g) =>
          '<button class="tab" role="tab" type="button" data-group="' + g.id + '" aria-selected="' +
          (g.id === state.payloadGroup) + '">' + esc(g.label) + "</button>"
      )
      .join("");
  }

  function renderPayloads() {
    const g = PB.payloadGroups.find((x) => x.id === state.payloadGroup) || PB.payloadGroups[0];
    $("#payloadBody").innerHTML =
      '<div class="callout"><strong>' + esc(g.label) + ".</strong> " + esc(g.note) + "</div>" +
      g.items
        .map(
          (it) =>
            '<div class="payload">' +
              "<h4>" + esc(it.name) + "</h4>" +
              '<p class="why">' + esc(it.why) + "</p>" +
              codeBlock(it.code, it.name) +
              '<p class="expect">expected signal → ' + esc(it.expect) + "</p>" +
            "</div>"
        )
        .join("");
  }

  /* ---------------- controls ---------------- */
  function renderMitigations() {
    $("#mitigationTable tbody").innerHTML = PB.mitigations
      .map(
        (m) =>
          "<tr><td>" + esc(m.name) + "</td><td>" + esc(m.layer) + "</td><td>" + esc(m.effort) +
          "</td><td>" + esc(m.stops) + "</td><td>" + esc(m.residual) + "</td></tr>"
      )
      .join("");
  }

  /* ---------------- timeline ---------------- */
  function renderTimeline() {
    $("#timelineList").innerHTML = PB.timeline
      .map(
        (t) =>
          '<div class="tl-item' + (t.major ? " major" : "") + '">' +
            '<div class="tl-date">' + esc(t.date) + "</div>" +
            '<div class="tl-title">' + esc(t.title) + "</div>" +
            '<p class="tl-desc">' + esc(t.desc) + "</p>" +
            '<span class="tl-tag">' + esc(t.tag) + "</span>" +
          "</div>"
      )
      .join("");
  }

  /* ---------------- glossary ---------------- */
  function renderGlossary() {
    $("#glossaryGrid").innerHTML = PB.glossary
      .map((g) => '<div class="gterm" id="g-' + slug(g.term) + '"><h4>' + esc(g.term) + "</h4><p>" + esc(g.def) + "</p></div>")
      .join("");
  }

  /* ---------------- references ---------------- */
  function renderReferences() {
    $("#referenceBody").innerHTML = PB.references
      .map(
        (grp) =>
          '<div class="ref-group"><h3>' + esc(grp.group) + "</h3><ul class=\"ref-list\">" +
          grp.items
            .map(
              (r) =>
                "<li><a href=\"" + esc(r.u) + "\" target=\"_blank\" rel=\"noopener noreferrer\">" + esc(r.t) +
                "</a> <span class=\"who\">— " + esc(r.who) + "</span></li>"
            )
            .join("") +
          "</ul></div>"
      )
      .join("");
  }

  /* ---------------- search ---------------- */
  function buildIndex() {
    const items = [];
    PB.techniques.forEach((t) =>
      items.push({ kind: "Technique", label: t.name, sub: t.id + " · " + t.family, act: () => openTechnique(t.id) })
    );
    PB.payloadGroups.forEach((g) =>
      g.items.forEach((it) =>
        items.push({
          kind: "Payload",
          label: it.name,
          sub: g.label + " · " + it.expect,
          act: () => { state.payloadGroup = g.id; renderPayloadTabs(); renderPayloads(); location.hash = "#payloads"; }
        })
      )
    );
    PB.glossary.forEach((g) =>
      items.push({ kind: "Glossary", label: g.term, sub: g.def.slice(0, 70) + "…", act: () => { location.hash = "#glossary"; } })
    );
    PB.mitigations.forEach((m) =>
      items.push({ kind: "Control", label: m.name, sub: m.layer + " · " + m.stops.slice(0, 60) + "…", act: () => { location.hash = "#defense"; } })
    );
    PB.phases.forEach((p) =>
      items.push({
        kind: "Phase",
        label: p.n + " · " + p.title,
        sub: p.objective,
        act: () => {
          location.hash = "#playbook";
          const el = document.querySelector('.phase[data-phase="' + p.n + '"]');
          if (el) { el.open = true; el.scrollIntoView({ block: "center" }); }
        }
      })
    );
    return items;
  }

  let INDEX = [];

  function runSearch(q) {
    const box = $("#searchResults");
    q = q.trim().toLowerCase();
    if (!q) { box.hidden = true; box.innerHTML = ""; return; }
    const terms = q.split(/\s+/);
    const hits = INDEX.map((it) => {
      const hay = (it.label + " " + it.sub + " " + it.kind).toLowerCase();
      let score = 0;
      terms.forEach((t) => {
        if (it.label.toLowerCase().includes(t)) score += 3;
        if (hay.includes(t)) score += 1;
      });
      return { it, score };
    })
      .filter((x) => x.score > 0)
      .sort((a, b) => b.score - a.score)
      .slice(0, 12);

    if (!hits.length) {
      box.innerHTML = '<div class="sr-empty">No match. Try “exfil”, “memory”, “unicode”, “canary”…</div>';
      box.hidden = false;
      return;
    }
    box.innerHTML = hits
      .map(
        ({ it }, i) =>
          '<button class="sr-item" type="button" data-hit="' + i + '">' + esc(it.label) +
          "<small>" + esc(it.kind) + " — " + esc(it.sub) + "</small></button>"
      )
      .join("");
    box.hidden = false;
    box._hits = hits.map((h) => h.it);
  }

  /* ---------------- bookmarkable technique links ---------------- */
  function openFromHash() {
    const m = /^#tech-(T\d+)$/.exec(location.hash);
    if (m) openTechnique(m[1]);
  }

  /* ---------------- events ---------------- */
  function bind() {
    document.addEventListener("click", (e) => {
      const copy = e.target.closest("[data-copy]");
      if (copy) {
        const el = document.getElementById(copy.dataset.copy);
        if (el) {
          const txt = el.textContent;
          const done = () => {
            copy.textContent = "copied";
            copy.classList.add("done");
            setTimeout(() => { copy.textContent = "copy"; copy.classList.remove("done"); }, 1200);
          };
          if (navigator.clipboard && navigator.clipboard.writeText) navigator.clipboard.writeText(txt).then(done, () => fallbackCopy(txt, done));
          else fallbackCopy(txt, done);
        }
        return;
      }

      const tech = e.target.closest("[data-tech]");
      if (tech) {
        history.replaceState(null, "", "#tech-" + tech.dataset.tech);
        openTechnique(tech.dataset.tech);
        return;
      }

      const chip = e.target.closest("[data-family]");
      if (chip) {
        state.family = chip.dataset.family;
        renderChips();
        renderTechniques();
        return;
      }

      const tab = e.target.closest("[data-group]");
      if (tab) {
        state.payloadGroup = tab.dataset.group;
        renderPayloadTabs();
        renderPayloads();
        return;
      }

      const hit = e.target.closest("[data-hit]");
      if (hit) {
        const items = $("#searchResults")._hits || [];
        const it = items[Number(hit.dataset.hit)];
        $("#searchResults").hidden = true;
        $("#search").value = "";
        if (it) it.act();
        return;
      }

      if (!e.target.closest(".search-wrap")) $("#searchResults").hidden = true;
    });

    document.addEventListener("change", (e) => {
      const cb = e.target.closest("[data-check]");
      if (cb) {
        checks[cb.dataset.check] = cb.checked;
        if (!cb.checked) delete checks[cb.dataset.check];
        saveChecks();
      }
      if (e.target.id === "impactOnly") {
        state.highOnly = e.target.checked;
        renderTechniques();
      }
    });

    const search = $("#search");
    search.addEventListener("input", (e) => {
      state.query = "";
      runSearch(e.target.value);
    });
    search.addEventListener("keydown", (e) => {
      if (e.key === "Escape") { search.value = ""; $("#searchResults").hidden = true; search.blur(); }
      if (e.key === "Enter") {
        const first = $(".sr-item", $("#searchResults"));
        if (first) first.click();
      }
    });

    document.addEventListener("keydown", (e) => {
      if (e.key === "/" && document.activeElement !== search) {
        e.preventDefault();
        search.focus();
      }
      if (e.key === "Escape") {
        const dlg = $("#techniqueModal");
        if (dlg.open) dlg.close();
      }
    });

    $("#themeToggle").addEventListener("click", () => {
      const cur = document.documentElement.getAttribute("data-theme");
      applyTheme(cur === "dark" ? "light" : "dark");
    });

    $("#printBtn").addEventListener("click", () => window.print());
    $("#resetProgress").addEventListener("click", () => {
      checks = {};
      saveChecks();
      $$("[data-check]").forEach((cb) => (cb.checked = false));
    });

    const dlg = $("#techniqueModal");
    $("#modalClose").addEventListener("click", () => dlg.close());
    dlg.addEventListener("click", (e) => {
      if (e.target === dlg) dlg.close();
    });
    dlg.addEventListener("close", () => history.replaceState(null, "", "#taxonomy"));

    const navToggle = $("#navToggle");
    navToggle.addEventListener("click", () => {
      const nav = $("#sidenav");
      const open = nav.classList.toggle("open");
      navToggle.setAttribute("aria-expanded", String(open));
    });
    $$("#mainNav a").forEach((a) =>
      a.addEventListener("click", () => {
        $("#sidenav").classList.remove("open");
        $("#navToggle").setAttribute("aria-expanded", "false");
      })
    );
  }

  function fallbackCopy(txt, done) {
    const ta = document.createElement("textarea");
    ta.value = txt;
    ta.style.position = "fixed";
    ta.style.opacity = "0";
    document.body.appendChild(ta);
    ta.select();
    try { document.execCommand("copy"); done(); } catch (e) {}
    document.body.removeChild(ta);
  }

  /* ---------------- boot ---------------- */
  function init() {
    if (!window.PB || !PB.techniques) {
      document.body.insertAdjacentHTML("afterbegin", '<p style="padding:1rem">Data failed to load — check assets/data.js and assets/techniques.js.</p>');
      return;
    }
    // build stamp: print as authored (no timezone shifting)
    const d = new Date(PB.meta.compiled + "T00:00:00");
    $("#buildDate").textContent = isNaN(d)
      ? PB.meta.compiled
      : d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");

    renderNav();
    renderStats();
    renderFoundations();
    renderSurfaces();
    renderChips();
    renderTechniques();
    renderPhases();
    renderPayloadTabs();
    renderPayloads();
    renderMitigations();
    renderTimeline();
    renderGlossary();
    renderReferences();

    INDEX = buildIndex();
    updateProgress();
    initScrollspy();
    bind();
    openFromHash();

    // deep links to a section work even though sections are rendered after load
    if (location.hash && !/^#tech-/.test(location.hash)) {
      const target = document.getElementById(location.hash.slice(1));
      if (target) requestAnimationFrame(() => target.scrollIntoView({ block: "start" }));
    }
  }

  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", init);
  else init();
})();
