(() => {
  const SESSION_TOKEN =
    document.querySelector('meta[name="adforge-token"]')?.getAttribute("content") || "";

  const appState = {
    mode: "wizard",
    step: 1,
    presets: null,
    blueprint: null,
    permCategoryFilter: "All",
    preview: null,
  };

  const CATEGORIES = [
    "All",
    "OU Delegation",
    "SMB File Shares",
    "Remote Access / RDP",
    "Privileged Groups",
    "JIT Elevation",
  ];

  const ROLE_LABELS = {
    tier0_admin: "Tier-0 Admin",
    tier1_server_ops: "Tier-1 Server Ops",
    tier2_helpdesk: "Tier-2 Helpdesk",
    standard_staff: "Standard Staff",
  };

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function authHeaders() {
    return {
      "Content-Type": "application/json",
      "X-ADForge-Token": SESSION_TOKEN,
    };
  }

  function riskPill(risk) {
    const map = { low: "pill-green", medium: "pill-yellow", high: "pill-red" };
    return `<span class="pill ${map[risk] || "pill-muted"}">${esc(risk)} risk</span>`;
  }

  function switchMode(mode) {
    appState.mode = mode;
    document.getElementById("mode-wizard-btn").classList.toggle("active", mode === "wizard");
    document.getElementById("mode-console-btn").classList.toggle("active", mode === "console");
    document.getElementById("view-wizard").classList.toggle("hidden", mode !== "wizard");
    document.getElementById("view-console").classList.toggle("hidden", mode !== "console");
    if (mode === "console" && appState.preview) renderConsole();
  }

  function setStep(step) {
    appState.step = Math.max(1, Math.min(5, step));
    syncFormToBlueprint();

    document.querySelectorAll(".wizard-step").forEach((el, idx) => {
      el.classList.toggle("hidden", idx + 1 !== appState.step);
    });
    document.querySelectorAll("#wizard-stepper .step-tab").forEach((tab) => {
      const s = Number(tab.dataset.step);
      tab.classList.toggle("active", s === appState.step);
      tab.classList.toggle("done", s < appState.step);
    });

    document.getElementById("step-indicator").textContent = `Step ${appState.step} of 5`;
    document.getElementById("prev-step-btn").disabled = appState.step === 1;
    document.getElementById("next-step-btn").textContent = appState.step === 5 ? "Download ZIP →" : "Next →";

    if (appState.step === 2) {
      renderDepartments();
      renderUsersRoster();
    }
    if (appState.step === 3) renderWizardPermissions();
    if (appState.step === 4) renderHardeningGrid();
    if (appState.step === 5) renderExportPreview();
  }

  function syncBlueprintToForm() {
    const bp = appState.blueprint;
    document.getElementById("ta-username").value = bp.top_admin.username;
    document.getElementById("ta-display").value = bp.top_admin.display_name;
    document.getElementById("ta-group").value = bp.top_admin.tier0_group_name;
    document.getElementById("ta-breakglass").checked = Boolean(bp.top_admin.breakglass_admin);

    document.getElementById("net-fqdn").value = bp.network.domain_fqdn;
    document.getElementById("net-netbios").value = bp.network.netbios_name;
    document.getElementById("net-dc").value = bp.network.dc_hostname;
    document.getElementById("net-ip").value = bp.network.static_ip;
    document.getElementById("net-mask").value = bp.network.subnet_mask;
    document.getElementById("net-gw").value = bp.network.gateway;
    document.getElementById("net-dns").value = bp.network.dns_forwarders.join(", ");
    document.getElementById("net-rdns").checked = Boolean(bp.network.reverse_dns_zone);
    document.getElementById("net-sec-enable").checked = Boolean(bp.network.enable_secondary_dc);
    document.getElementById("net-sec-host").value = bp.network.secondary_dc_hostname || "DC02";
    document.getElementById("net-sec-ip").value = bp.network.secondary_dc_ip || "192.168.10.11";
    document.getElementById("secondary-dc-fields").classList.toggle("hidden", !bp.network.enable_secondary_dc);

    document.getElementById("store-home-letter").value = bp.storage.home_drive_letter;
    document.getElementById("store-home-root").value = bp.storage.home_share_root;
    document.getElementById("store-dept-letter").value = bp.storage.dept_drive_letter;
    document.getElementById("store-dept-root").value = bp.storage.dept_share_root;
    document.getElementById("store-abe").checked = Boolean(bp.storage.access_based_enumeration);
    document.getElementById("store-laps").checked = Boolean(bp.storage.windows_laps);
    document.getElementById("store-bitlocker").checked = Boolean(bp.storage.bitlocker_ad_backup);

    document.getElementById("pp-admin-len").value = bp.password_policy.admin_min_length;
    document.getElementById("pp-staff-len").value = bp.password_policy.staff_min_length;
    document.getElementById("pp-lockout").value = bp.password_policy.lockout_threshold;
    document.getElementById("pp-lockout-min").value = bp.password_policy.lockout_duration_min;

    document.getElementById("top-domain-label").textContent = `${bp.network.domain_fqdn} · 127.0.0.1 Token Auth`;
    renderScenarioCards();
    renderDepartments();
    renderUsersRoster();
    renderHardeningGrid();
  }

  function syncFormToBlueprint() {
    if (!appState.blueprint) return;
    const bp = appState.blueprint;
    bp.top_admin.username = document.getElementById("ta-username").value.trim() || "adforge-admin";
    bp.top_admin.display_name = document.getElementById("ta-display").value.trim() || "AD-Forge Tier-0 Admin";
    bp.top_admin.tier0_group_name = document.getElementById("ta-group").value.trim() || "GRP-Tier0-ADForgeAdmins";
    bp.top_admin.breakglass_admin = document.getElementById("ta-breakglass").checked;

    bp.network.domain_fqdn = document.getElementById("net-fqdn").value.trim() || "corp.local";
    bp.network.netbios_name = document.getElementById("net-netbios").value.trim().toUpperCase() || "CORP";
    bp.network.dc_hostname = document.getElementById("net-dc").value.trim() || "DC01";
    bp.network.static_ip = document.getElementById("net-ip").value.trim();
    bp.network.subnet_mask = document.getElementById("net-mask").value.trim();
    bp.network.gateway = document.getElementById("net-gw").value.trim();
    bp.network.reverse_dns_zone = document.getElementById("net-rdns").checked;
    bp.network.enable_secondary_dc = document.getElementById("net-sec-enable").checked;
    bp.network.secondary_dc_hostname = document.getElementById("net-sec-host").value.trim() || "DC02";
    bp.network.secondary_dc_ip = document.getElementById("net-sec-ip").value.trim();
    bp.network.dns_forwarders = document
      .getElementById("net-dns")
      .value.split(",")
      .map((s) => s.trim())
      .filter(Boolean);

    bp.storage.home_drive_letter = document.getElementById("store-home-letter").value.trim() || "V:";
    bp.storage.home_share_root = document.getElementById("store-home-root").value.trim();
    bp.storage.dept_drive_letter = document.getElementById("store-dept-letter").value.trim() || "S:";
    bp.storage.dept_share_root = document.getElementById("store-dept-root").value.trim();
    bp.storage.access_based_enumeration = document.getElementById("store-abe").checked;
    bp.storage.windows_laps = document.getElementById("store-laps").checked;
    bp.storage.bitlocker_ad_backup = document.getElementById("store-bitlocker").checked;

    bp.password_policy.admin_min_length = Number(document.getElementById("pp-admin-len").value || 18);
    bp.password_policy.staff_min_length = Number(document.getElementById("pp-staff-len").value || 14);
    bp.password_policy.lockout_threshold = Number(document.getElementById("pp-lockout").value || 5);
    bp.password_policy.lockout_duration_min = Number(document.getElementById("pp-lockout-min").value || 30);

    document.getElementById("top-domain-label").textContent = `${bp.network.domain_fqdn} · 127.0.0.1 Token Auth`;
  }

  function renderScenarioCards() {
    const container = document.getElementById("scenario-cards");
    const scenarios = Object.values(appState.presets.scenarios);
    container.innerHTML = scenarios
      .map(
        (sc) => `
        <button class="scenario-card ${appState.blueprint.scenario === sc.id ? "selected" : ""}" data-scenario="${esc(sc.id)}">
          <h3>${esc(sc.label)}</h3>
          <p>${esc(sc.tagline)}</p>
        </button>`
      )
      .join("");

    container.querySelectorAll(".scenario-card").forEach((card) => {
      card.addEventListener("click", async () => {
        const sc = appState.presets.scenarios[card.dataset.scenario];
        appState.blueprint.scenario = sc.id;
        appState.blueprint.top_admin = JSON.parse(JSON.stringify(sc.top_admin));
        appState.blueprint.network = JSON.parse(JSON.stringify(sc.network));
        appState.blueprint.organization = JSON.parse(JSON.stringify(sc.organization));
        appState.blueprint.storage = JSON.parse(JSON.stringify(sc.storage));
        appState.blueprint.password_policy = JSON.parse(JSON.stringify(sc.password_policy));
        appState.blueprint.hardening_profile = sc.hardening_profile;
        appState.blueprint.hardening = JSON.parse(
          JSON.stringify(appState.presets.hardening_presets[sc.hardening_profile])
        );
        syncBlueprintToForm();
        await regeneratePermissions();
      });
    });
  }

  function renderDepartments() {
    const depts = appState.blueprint.organization.departments;
    const container = document.getElementById("dept-chips");
    container.innerHTML = depts
      .map(
        (d, idx) => `
        <span class="dept-chip">
          ${esc(d)}
          <button type="button" class="dept-rename-btn" data-rename-idx="${idx}" title="Rename OU">✎</button>
          <button type="button" data-del-idx="${idx}" title="Delete OU">&times;</button>
        </span>`
      )
      .join("");

    container.querySelectorAll("[data-del-idx]").forEach((btn) => {
      btn.addEventListener("click", () => {
        if (depts.length <= 1) return;
        depts.splice(Number(btn.dataset.delIdx), 1);
        renderDepartments();
      });
    });

    container.querySelectorAll("[data-rename-idx]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const idx = Number(btn.dataset.renameIdx);
        const current = depts[idx];
        const next = window.prompt("Rename Department OU:", current);
        if (next && next.trim()) {
          const clean = next.trim();
          depts[idx] = clean;
          appState.blueprint.organization.users.forEach((u) => {
            if (u.department === current) u.department = clean;
          });
          renderDepartments();
          renderUsersRoster();
        }
      });
    });

    const opts = depts.map((d) => `<option value="${esc(d)}">${esc(d)}</option>`).join("");
    document.getElementById("u-dept").innerHTML = opts;
    document.getElementById("bulk-dept").innerHTML = opts;
  }

  function renderUsersRoster() {
    const tbody = document.getElementById("users-roster-body");
    const users = appState.blueprint.organization.users;
    if (!users.length) {
      tbody.innerHTML = `<tr><td colspan="5" style="text-align:center; color:var(--nord4);">No custom users added yet (top admin is always provisioned).</td></tr>`;
      return;
    }
    tbody.innerHTML = users
      .map(
        (u, idx) => `
        <tr>
          <td style="font-family:var(--font-mono); color:var(--nord8);">${esc(u.username)}</td>
          <td>${esc(u.display_name)}</td>
          <td><span class="pill pill-muted">${esc(u.department || "General")}</span></td>
          <td><span class="pill pill-frost">${esc(ROLE_LABELS[u.role] || u.role)}</span></td>
          <td><button class="btn btn-sm" data-del-user="${idx}">Remove</button></td>
        </tr>`
      )
      .join("");

    tbody.querySelectorAll("[data-del-user]").forEach((btn) => {
      btn.addEventListener("click", () => {
        users.splice(Number(btn.dataset.delUser), 1);
        renderUsersRoster();
      });
    });
  }

  async function regeneratePermissions() {
    syncFormToBlueprint();
    const customRules = appState.blueprint.permissions.filter((r) => r.custom);
    const res = await fetch("/api/blueprint/generate-permissions", {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify({
        domain_fqdn: appState.blueprint.network.domain_fqdn,
        departments: appState.blueprint.organization.departments,
        scenario: appState.blueprint.scenario,
        tier0_group_name: appState.blueprint.top_admin.tier0_group_name,
        dc_hostname: appState.blueprint.network.dc_hostname,
        home_drive: appState.blueprint.storage.home_drive_letter,
        dept_drive: appState.blueprint.storage.dept_drive_letter,
      }),
    });
    const data = await res.json();
    appState.blueprint.permissions = [...data.permissions, ...customRules];
    renderWizardPermissions();
  }

  function openBlastDrawer(rule) {
    const statusText = rule.enabled ? "ENABLED (Applied on DC)" : "STAGED (Disabled at rest)";
    const deniedText =
      rule.explicitly_denied ||
      `All groups outside ${rule.principal_group} remain denied; Tier-0 Domain Controllers remain strictly isolated.`;
    const jitText = rule.jit_hours
      ? `Auto-expires after ${rule.jit_hours} hour(s) via PAM TTL / scheduled revocation.`
      : "Standing scoped delegation (no JIT timer).";
    const psPreview = rule.enabled
      ? `.\\server\\Set-ADForgePermissions.ps1 -Enable "${rule.id}"${rule.jit_hours ? ` -JitHours ${rule.jit_hours}` : ""}`
      : `# STAGED — kept disabled at rest:\n# .\\server\\Set-ADForgePermissions.ps1 -Enable "${rule.id}"`;

    document.getElementById("drawer-content").innerHTML = `
      <div class="card-elevated">
        <div style="display:flex; gap:8px; flex-wrap:wrap; margin-bottom:8px;">
          <span class="pill pill-frost">${esc(rule.category)}</span>
          ${riskPill(rule.risk_level)}
          <span class="pill ${rule.enabled ? "pill-green" : "pill-muted"}">${esc(statusText)}</span>
        </div>
        <h3 style="font-size:1rem; margin-bottom:6px;">${esc(rule.name)}</h3>
      </div>
      <div class="card-elevated" style="border-left:4px solid var(--nord14);">
        <div style="font-size:0.74rem; color:var(--nord14); font-family:var(--font-mono); margin-bottom:4px;">WHO GETS ACCESS</div>
        <p style="font-size:0.85rem; color:var(--nord5);">${esc(rule.plain_english_impact)}</p>
        <div class="perm-meta" style="margin-top:8px;"><strong>Principal:</strong> ${esc(rule.principal_group)}</div>
        <div class="perm-meta"><strong>Target:</strong> ${esc(rule.target)}</div>
        <div class="perm-meta"><strong>Access Level:</strong> ${esc(rule.access_level)}</div>
      </div>
      <div class="card-elevated" style="border-left:4px solid var(--nord11);">
        <div style="font-size:0.74rem; color:var(--nord11); font-family:var(--font-mono); margin-bottom:4px;">WHO IS EXPLICITLY DENIED</div>
        <p style="font-size:0.85rem; color:var(--nord5);">${esc(deniedText)}</p>
        <div class="perm-meta" style="margin-top:6px;"><strong>JIT Policy:</strong> ${esc(jitText)}</div>
      </div>
      <div>
        <div style="font-size:0.74rem; color:var(--nord8); font-family:var(--font-mono); margin-bottom:6px;">POWERSHELL COMMAND PREVIEW</div>
        <div class="code-box">${esc(psPreview)}</div>
      </div>
    `;
    document.getElementById("blast-drawer-backdrop").classList.remove("hidden");
  }

  function renderWizardPermissions() {
    const filterWrap = document.getElementById("perm-cat-filters");
    filterWrap.innerHTML = CATEGORIES.map(
      (cat) =>
        `<button class="filter-pill ${appState.permCategoryFilter === cat ? "active" : ""}" data-cat="${esc(cat)}">${esc(cat)}</button>`
    ).join("");

    filterWrap.querySelectorAll(".filter-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        appState.permCategoryFilter = btn.dataset.cat;
        renderWizardPermissions();
      });
    });

    const list = document.getElementById("wizard-perm-list");
    const rules = appState.blueprint.permissions.filter(
      (r) => appState.permCategoryFilter === "All" || r.category === appState.permCategoryFilter
    );

    list.innerHTML = rules
      .map(
        (r) => `
      <div class="perm-row ${r.enabled ? "" : "staged"}">
        <div class="perm-main">
          <div class="perm-title-line">
            <strong>${esc(r.name)}</strong>
            <span class="pill pill-frost">${esc(r.category)}</span>
            ${r.custom ? `<span class="pill pill-yellow">Custom</span>` : ""}
            ${riskPill(r.risk_level)}
            <span class="pill ${r.enabled ? "pill-green" : "pill-muted"}">${r.enabled ? "Enabled" : "Staged (Disabled)"}</span>
          </div>
          <div class="perm-meta">${esc(r.principal_group)} → ${esc(r.target)}</div>
          <div class="perm-meta" style="color:var(--nord8);">${esc(r.access_level)}</div>
        </div>
        <div class="perm-controls">
          ${
            r.category === "JIT Elevation" || r.jit_hours
              ? `<select class="jit-select" data-jit-id="${esc(r.id)}" aria-label="JIT duration">
                  ${[1, 2, 4, 8, 12].map((h) => `<option value="${h}" ${Number(r.jit_hours) === h ? "selected" : ""}>JIT ${h}h</option>`).join("")}
                </select>`
              : ""
          }
          <button class="btn btn-sm" data-blast-id="${esc(r.id)}">Blast Radius</button>
          <label class="switch" title="Toggle Enabled / Staged">
            <input type="checkbox" data-perm-id="${esc(r.id)}" ${r.enabled ? "checked" : ""} />
            <span class="slider"></span>
          </label>
        </div>
      </div>`
      )
      .join("");

    list.querySelectorAll("input[data-perm-id]").forEach((cb) => {
      cb.addEventListener("change", () => {
        const rule = appState.blueprint.permissions.find((x) => x.id === cb.dataset.permId);
        if (rule) {
          rule.enabled = cb.checked;
          renderWizardPermissions();
        }
      });
    });

    list.querySelectorAll("select[data-jit-id]").forEach((sel) => {
      sel.addEventListener("change", () => {
        const rule = appState.blueprint.permissions.find((x) => x.id === sel.dataset.jitId);
        if (rule) rule.jit_hours = Number(sel.value);
      });
    });

    list.querySelectorAll("button[data-blast-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const rule = appState.blueprint.permissions.find((x) => x.id === btn.dataset.blastId);
        if (rule) openBlastDrawer(rule);
      });
    });
  }

  function renderHardeningGrid() {
    const controls = appState.presets.hardening_controls;
    const h = appState.blueprint.hardening;
    const activeCount = controls.filter((c) => Boolean(h[c.key])).length;
    document.getElementById("hardening-counter").textContent = `${activeCount} / ${controls.length} Active`;

    document.querySelectorAll("#hardening-preset-btns .filter-pill").forEach((btn) => {
      btn.classList.toggle("active", btn.dataset.hpreset === appState.blueprint.hardening_profile);
    });

    const grid = document.getElementById("hardening-grid");
    grid.innerHTML = controls
      .map((c) => {
        const on = Boolean(h[c.key]);
        return `
          <div class="hardening-card ${on ? "active-pass" : "active-off"}">
            <div class="hardening-head">
              <div>
                <strong style="font-size:0.86rem;">${esc(c.label)}</strong>
                <div style="margin-top:4px; display:flex; gap:6px;">
                  <span class="pill pill-muted">${esc(c.category)}</span>
                  ${riskPill(c.severity)}
                </div>
              </div>
              <label class="switch">
                <input type="checkbox" data-hkey="${esc(c.key)}" ${on ? "checked" : ""} />
                <span class="slider"></span>
              </label>
            </div>
            <div class="hardening-tooltip">${esc(c.tooltip)}</div>
          </div>`;
      })
      .join("");

    grid.querySelectorAll("input[data-hkey]").forEach((cb) => {
      cb.addEventListener("change", () => {
        appState.blueprint.hardening[cb.dataset.hkey] = cb.checked;
        appState.blueprint.hardening_profile = "custom";
        renderHardeningGrid();
      });
    });
  }

  function renderExportPreview() {
    syncFormToBlueprint();
    const bp = appState.blueprint;
    const enabledPerms = bp.permissions.filter((p) => p.enabled).length;
    const activeHardening = Object.values(bp.hardening).filter(Boolean).length;
    const dcSummary = bp.network.enable_secondary_dc
      ? `${bp.network.dc_hostname} + ${bp.network.secondary_dc_hostname} (HA)`
      : `${bp.network.dc_hostname} (Single DC)`;

    const launchCmd = bp.network.enable_secondary_dc
      ? `# Primary DC (${bp.network.dc_hostname}):\n.\\server\\Start-ADForge.ps1 -BlueprintPath .\\exports\\domain-blueprint.json -SignScripts\n\n# Secondary Replica DC (${bp.network.secondary_dc_hostname} @ ${bp.network.secondary_dc_ip}):\n.\\server\\Add-ReplicaDC.ps1 -BlueprintPath .\\exports\\domain-blueprint.json -SignScripts`
      : `.\\server\\Start-ADForge.ps1 -BlueprintPath .\\exports\\domain-blueprint.json -SignScripts`;
    document.getElementById("server-launch-cmd").textContent = launchCmd;

    document.getElementById("export-summary-cards").innerHTML = `
      <div class="card-elevated">
        <div style="font-size:0.72rem; color:var(--nord4); font-family:var(--font-mono);">DOMAIN &amp; DC TOPOLOGY</div>
        <div style="font-weight:700; color:var(--nord8); margin-top:4px;">${esc(bp.network.domain_fqdn)} · ${esc(dcSummary)}</div>
        <div class="perm-meta">${esc(bp.top_admin.username)} (${esc(bp.top_admin.tier0_group_name)})</div>
      </div>
      <div class="card-elevated">
        <div style="font-size:0.72rem; color:var(--nord4); font-family:var(--font-mono);">ORG &amp; USERS</div>
        <div style="font-weight:700; color:var(--nord6); margin-top:4px;">${bp.organization.departments.length} Depts · ${bp.organization.users.length + 1} Users</div>
        <div class="perm-meta">BreakGlass: ${bp.top_admin.breakglass_admin ? "Enabled" : "Disabled"}</div>
      </div>
      <div class="card-elevated">
        <div style="font-size:0.72rem; color:var(--nord4); font-family:var(--font-mono);">PERMISSIONS</div>
        <div style="font-weight:700; color:var(--nord14); margin-top:4px;">${enabledPerms} Enabled / ${bp.permissions.length - enabledPerms} Staged</div>
        <div class="perm-meta">Shares: ${esc(bp.storage.home_drive_letter)} + ${esc(bp.storage.dept_drive_letter)} (ABE)</div>
      </div>
      <div class="card-elevated">
        <div style="font-size:0.72rem; color:var(--nord4); font-family:var(--font-mono);">HARDENING</div>
        <div style="font-weight:700; color:var(--nord14); margin-top:4px;">${activeHardening} / ${Object.keys(bp.hardening).length} Controls</div>
        <div class="perm-meta">LAPS: ${bp.storage.windows_laps ? "On" : "Off"} · BitLocker: ${bp.storage.bitlocker_ad_backup ? "On" : "Off"}</div>
      </div>
    `;

    document.getElementById("blueprint-json-preview").textContent = JSON.stringify(bp, null, 2);
  }

  async function validateBlueprintApi() {
    syncFormToBlueprint();
    const res = await fetch("/api/blueprint/validate", {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify(appState.blueprint),
    });
    const data = await res.json();
    const pill = document.getElementById("validation-pill");
    if (data.valid) {
      pill.className = "pill pill-green";
      pill.textContent = "Schema Valid ✓";
    } else {
      pill.className = "pill pill-red";
      pill.textContent = `${(data.errors || []).length} Validation Error(s)`;
    }
    return data;
  }

  async function exportBundleApi() {
    syncFormToBlueprint();
    const res = await fetch("/api/blueprint/export", {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify(appState.blueprint),
    });
    const data = await res.json();
    const box = document.getElementById("export-result");
    box.classList.remove("hidden");
    if (res.ok && data.exported) {
      document.getElementById("validation-pill").className = "pill pill-green";
      document.getElementById("validation-pill").textContent = "Exported ✓";
      box.innerHTML = `
        <strong style="color:var(--nord14);">Exported blueprint, client-bundle/, and ad-forge-bundle.zip!</strong>
        <div class="perm-meta" style="margin-top:6px;">Blueprint: <code>${esc(data.blueprint_path)}</code></div>
        <div class="perm-meta">Bundle ZIP: <code>${esc(data.zip_path)}</code></div>
        <div class="perm-meta" style="margin-top:6px;">Files: ${data.files.map((f) => `<code>${esc(f)}</code>`).join(", ")}</div>
      `;
    } else {
      box.innerHTML = `<strong style="color:var(--nord11);">Validation failed:</strong> ${(data.errors || [data.error]).map(esc).join("; ")}`;
    }
  }

  async function downloadBundleZipApi() {
    syncFormToBlueprint();
    const res = await fetch("/api/blueprint/export-zip", {
      method: "POST",
      headers: authHeaders(),
      body: JSON.stringify(appState.blueprint),
    });
    if (!res.ok) {
      const err = await res.json();
      const box = document.getElementById("export-result");
      box.classList.remove("hidden");
      box.innerHTML = `<strong style="color:var(--nord11);">ZIP export failed:</strong> ${(err.errors || [err.error]).map(esc).join("; ")}`;
      return;
    }
    const blob = await res.blob();
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = "ad-forge-bundle.zip";
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  function renderConsole() {
    const p = appState.preview;
    document.getElementById("console-score").textContent = `${p.posture_score}/100`;
    document.getElementById("console-domain-title").textContent = `Live Admin Console · ${p.domain_fqdn} (${p.dc_hostname})`;
    document.getElementById("console-controls-pill").textContent = `${p.passing_controls} / ${p.total_controls} Controls Verified`;
    document.getElementById("console-tier0-group").textContent = p.top_admin.tier0_group_name;
    document.getElementById("console-client-count").textContent = `${p.joined_clients.length} Managed`;

    const circ = 2 * Math.PI * 76;
    const offset = circ * (1 - p.posture_score / 100);
    document.getElementById("posture-arc").setAttribute("stroke-dasharray", circ.toFixed(1));
    document.getElementById("posture-arc").setAttribute("stroke-dashoffset", offset.toFixed(1));

    const hl = p.host_lockdown;
    document.getElementById("console-lockdown-strip").innerHTML = `
      <div class="lockdown-item">
        <div style="display:flex; justify-content:space-between; align-items:center;">
          <strong style="font-size:0.8rem;">Host NTFS ACLs</strong>
          <span class="pill pill-green">${esc(hl.ntfs_acls.status.toUpperCase())}</span>
        </div>
        <div class="perm-meta" style="margin-top:4px;">${esc(hl.ntfs_acls.detail)}</div>
      </div>
      <div class="lockdown-item">
        <div style="display:flex; justify-content:space-between; align-items:center;">
          <strong style="font-size:0.8rem;">DC Logon Lock</strong>
          <span class="pill pill-green">${esc(hl.dc_logon_lock.status.toUpperCase())}</span>
        </div>
        <div class="perm-meta" style="margin-top:4px;">${esc(hl.dc_logon_lock.detail)}</div>
      </div>
      <div class="lockdown-item">
        <div style="display:flex; justify-content:space-between; align-items:center;">
          <strong style="font-size:0.8rem;">Script Signing (AllSigned)</strong>
          <span class="pill pill-green">${esc(hl.script_signing.status.toUpperCase())}</span>
        </div>
        <div class="perm-meta" style="margin-top:4px;">${esc(hl.script_signing.detail)}</div>
      </div>
    `;

    const topo = p.dc_topology;
    if (topo) {
      const replPill = document.getElementById("console-repl-pill");
      replPill.className = topo.replication_failures === 0 ? "pill pill-green" : "pill pill-red";
      replPill.textContent = `${topo.ha_enabled ? "HA Active" : "Single DC"} · ${topo.replication_failures} Replication Failures · Synced ${topo.last_sync}`;
      document.getElementById("console-dc-topology").innerHTML = topo.controllers
        .map(
          (dc) => `
          <div class="card-elevated" style="border-left:4px solid var(--nord14);">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; margin-bottom:6px;">
              <strong>${esc(dc.hostname)}</strong>
              <span class="pill pill-green">${esc(dc.status.toUpperCase())}</span>
            </div>
            <div class="perm-meta" style="color:var(--nord8); margin-bottom:4px;">${esc(dc.ip)} · ${esc(dc.role)}</div>
            <div class="perm-meta">Inbound: ${esc(dc.inbound_sync)} | Outbound: ${esc(dc.outbound_sync)}</div>
          </div>`
        )
        .join("");
    }

    document.getElementById("console-hardening-grid").innerHTML = p.controls
      .map((c) => {
        const pass = c.status === "pass";
        return `
          <div class="hardening-card ${pass ? "active-pass" : "active-off"}">
            <div class="hardening-head">
              <strong style="font-size:0.84rem;">${esc(c.label)}</strong>
              <span class="pill ${pass ? "pill-green" : "pill-red"}">${pass ? "ENFORCED" : "ACTION NEEDED"}</span>
            </div>
            <div class="hardening-tooltip">${esc(c.detail)}</div>
          </div>`;
      })
      .join("");

    const permWrap = document.getElementById("console-perm-list");
    permWrap.innerHTML = p.permissions
      .map(
        (r) => `
      <div class="perm-row ${r.enabled ? "" : "staged"}">
        <div class="perm-main">
          <div class="perm-title-line">
            <strong>${esc(r.name)}</strong>
            <span class="pill pill-frost">${esc(r.category)}</span>
            ${riskPill(r.risk_level)}
            <span class="pill ${r.enabled ? "pill-green" : "pill-muted"}">${r.enabled ? "Enabled" : "Staged"}</span>
          </div>
          <div class="perm-meta">${esc(r.principal_group)} → ${esc(r.target)}</div>
        </div>
        <div class="perm-controls">
          <button class="btn btn-sm" data-cblast-id="${esc(r.id)}">Blast Radius</button>
          <label class="switch">
            <input type="checkbox" data-cperm-id="${esc(r.id)}" ${r.enabled ? "checked" : ""} />
            <span class="slider"></span>
          </label>
        </div>
      </div>`
      )
      .join("");

    permWrap.querySelectorAll("input[data-cperm-id]").forEach((cb) => {
      cb.addEventListener("change", async () => {
        const res = await fetch("/api/permissions/toggle", {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify({ id: cb.dataset.cpermId, enabled: cb.checked }),
        });
        if (res.ok) {
          const data = await res.json();
          const target = appState.preview.permissions.find((x) => x.id === cb.dataset.cpermId);
          if (target) target.enabled = data.rule.enabled;
          appState.preview.audit_log = data.audit_log;
          renderConsole();
        }
      });
    });

    permWrap.querySelectorAll("button[data-cblast-id]").forEach((btn) => {
      btn.addEventListener("click", () => {
        const rule = appState.preview.permissions.find((x) => x.id === btn.dataset.cblastId);
        if (rule) openBlastDrawer(rule);
      });
    });

    document.getElementById("console-ou-tree").innerHTML = p.ou_tree
      .map((node) => {
        const cls = node.tier.toLowerCase().replace("-", "");
        return `
          <div class="ou-node ${esc(cls)}">
            <div style="margin-bottom:4px;"><strong>${esc(node.tier)} · <code>${esc(node.ou)}</code></strong></div>
            <div style="font-size:0.8rem; color:var(--nord4); margin-bottom:6px;">${esc(node.description)}</div>
            <div style="display:flex; flex-wrap:wrap; gap:6px;">
              ${node.objects.map((o) => `<span class="pill pill-muted">${esc(o)}</span>`).join("")}
            </div>
          </div>`;
      })
      .join("");

    document.getElementById("console-clients-body").innerHTML = p.joined_clients
      .map(
        (cl) => `
      <tr>
        <td><strong>${esc(cl.hostname)}</strong><div style="font-size:0.74rem; color:var(--nord4);">${esc(cl.os)}</div></td>
        <td>${esc(cl.role)}</td>
        <td style="font-family:var(--font-mono);">${esc(cl.ip)}</td>
        <td><span class="pill pill-frost">${esc(cl.laps)}</span></td>
        <td><span class="pill pill-green">${esc(cl.bitlocker)}</span></td>
        <td><span class="pill ${cl.status === "online" ? "pill-green" : "pill-yellow"}">${esc(cl.status)} · ${esc(cl.last_seen)}</span></td>
      </tr>`
      )
      .join("");

    const logEl = document.getElementById("console-audit-log");
    logEl.textContent = "";
    p.audit_log.forEach((line) => {
      const div = document.createElement("div");
      if (line.includes("LIVE")) div.className = "audit-line-live";
      else if (line.includes("APPLY") || line.includes("LOCK") || line.includes("AUTH")) div.className = "audit-line-apply";
      else if (line.includes("STAGE")) div.className = "audit-line-stage";
      div.textContent = line;
      logEl.appendChild(div);
    });
    logEl.scrollTop = logEl.scrollHeight;
    loadAuditTrail();
  }

  async function loadAuditTrail() {
    const actionSel = document.getElementById("audit-filter-action");
    const statusSel = document.getElementById("audit-filter-status");
    const tbody = document.getElementById("console-audit-trail-body");
    if (!tbody || !actionSel || !statusSel) return;

    const params = new URLSearchParams({ limit: "50" });
    if (actionSel.value) params.set("action", actionSel.value);
    if (statusSel.value) params.set("status", statusSel.value);

    try {
      const res = await fetch(`/api/audit-trail?${params.toString()}`);
      if (!res.ok) return;
      const data = await res.json();

      const selectedAction = actionSel.value;
      actionSel.textContent = "";
      const allOpt = document.createElement("option");
      allOpt.value = "";
      allOpt.textContent = "All Actions";
      actionSel.appendChild(allOpt);
      (data.actions || []).forEach((act) => {
        const opt = document.createElement("option");
        opt.value = act;
        opt.textContent = act;
        if (act === selectedAction) opt.selected = true;
        actionSel.appendChild(opt);
      });

      tbody.textContent = "";
      if (!data.entries || data.entries.length === 0) {
        const tr = document.createElement("tr");
        const td = document.createElement("td");
        td.colSpan = 6;
        td.style.textAlign = "center";
        td.style.color = "var(--nord4)";
        td.textContent = "No audit entries yet. Toggle a permission above or run a server script to populate logs/audit.jsonl.";
        tr.appendChild(td);
        tbody.appendChild(tr);
        return;
      }

      data.entries.forEach((entry) => {
        const tr = document.createElement("tr");

        const tdTs = document.createElement("td");
        tdTs.style.fontFamily = "var(--font-mono)";
        tdTs.style.whiteSpace = "nowrap";
        tdTs.textContent = entry.timestamp || "";
        tr.appendChild(tdTs);

        const tdActor = document.createElement("td");
        tdActor.style.fontFamily = "var(--font-mono)";
        tdActor.textContent = entry.actor || "";
        tr.appendChild(tdActor);

        const tdAction = document.createElement("td");
        const actPill = document.createElement("span");
        actPill.className = "pill pill-frost";
        actPill.textContent = entry.action || "";
        tdAction.appendChild(actPill);
        tr.appendChild(tdAction);

        const tdTarget = document.createElement("td");
        tdTarget.style.fontFamily = "var(--font-mono)";
        tdTarget.textContent = entry.target || "";
        tr.appendChild(tdTarget);

        const tdDetails = document.createElement("td");
        tdDetails.textContent = entry.details || "";
        tr.appendChild(tdDetails);

        const tdStatus = document.createElement("td");
        const stPill = document.createElement("span");
        const isFail = String(entry.status || "").toUpperCase() === "FAILURE";
        stPill.className = `pill ${isFail ? "pill-red" : "pill-green"}`;
        stPill.textContent = entry.status || "SUCCESS";
        tdStatus.appendChild(stPill);
        tr.appendChild(tdStatus);

        tbody.appendChild(tr);
      });
    } catch (_) {
      // Ignore transient fetch errors while switching tabs
    }
  }

  async function init() {
    const [presetsRes, previewRes] = await Promise.all([
      fetch("/api/presets"),
      fetch("/api/preview-state"),
    ]);
    appState.presets = await presetsRes.json();
    appState.preview = await previewRes.json();
    appState.blueprint = JSON.parse(JSON.stringify(appState.presets.default_blueprint));

    syncBlueprintToForm();
    renderWizardPermissions();

    document.getElementById("mode-wizard-btn").addEventListener("click", () => switchMode("wizard"));
    document.getElementById("mode-console-btn").addEventListener("click", () => switchMode("console"));
    document.getElementById("audit-filter-action").addEventListener("change", loadAuditTrail);
    document.getElementById("audit-filter-status").addEventListener("change", loadAuditTrail);
    document.getElementById("audit-refresh-btn").addEventListener("click", loadAuditTrail);
    document.getElementById("net-sec-enable").addEventListener("change", (e) => {
      appState.blueprint.network.enable_secondary_dc = e.target.checked;
      document.getElementById("secondary-dc-fields").classList.toggle("hidden", !e.target.checked);
    });
    document.querySelectorAll("#wizard-stepper .step-tab").forEach((tab) => {
      tab.addEventListener("click", () => setStep(Number(tab.dataset.step)));
    });

    document.getElementById("prev-step-btn").addEventListener("click", () => setStep(appState.step - 1));
    document.getElementById("next-step-btn").addEventListener("click", () => {
      if (appState.step < 5) setStep(appState.step + 1);
      else downloadBundleZipApi();
    });

    document.getElementById("add-dept-btn").addEventListener("click", () => {
      const inp = document.getElementById("new-dept-input");
      const val = inp.value.trim();
      if (val && !appState.blueprint.organization.departments.includes(val)) {
        appState.blueprint.organization.departments.push(val);
        inp.value = "";
        renderDepartments();
      }
    });

    document.getElementById("add-user-btn").addEventListener("click", () => {
      const uname = document.getElementById("u-username").value.trim();
      if (!uname) return;
      const exists = appState.blueprint.organization.users.some((u) => u.username.toLowerCase() === uname.toLowerCase());
      if (exists) return;
      appState.blueprint.organization.users.push({
        username: uname,
        display_name: document.getElementById("u-display").value.trim() || uname,
        department: document.getElementById("u-dept").value,
        role: document.getElementById("u-role").value,
      });
      document.getElementById("u-username").value = "";
      document.getElementById("u-display").value = "";
      renderUsersRoster();
    });

    document.getElementById("bulk-gen-btn").addEventListener("click", () => {
      const pattern = document.getElementById("bulk-pattern").value.trim() || "staff-{n}";
      const count = Math.max(1, Math.min(50, Number(document.getElementById("bulk-count").value || 3)));
      const dept = document.getElementById("bulk-dept").value;
      const role = document.getElementById("bulk-role").value;
      const existing = new Set(appState.blueprint.organization.users.map((u) => u.username.toLowerCase()));
      let idx = 1;
      let added = 0;
      while (added < count && idx < 500) {
        const candidate = pattern.includes("{n}") ? pattern.replace("{n}", String(idx).padStart(2, "0")) : `${pattern}-${idx}`;
        idx += 1;
        if (existing.has(candidate.toLowerCase())) continue;
        existing.add(candidate.toLowerCase());
        appState.blueprint.organization.users.push({
          username: candidate,
          display_name: candidate.replace(/[-_]/g, " "),
          department: dept,
          role,
        });
        added += 1;
      }
      renderUsersRoster();
    });

    document.getElementById("regen-perms-btn").addEventListener("click", regeneratePermissions);

    const modal = document.getElementById("custom-rule-modal");
    document.getElementById("open-custom-rule-btn").addEventListener("click", () => modal.classList.remove("hidden"));
    document.getElementById("close-custom-modal-btn").addEventListener("click", () => modal.classList.add("hidden"));
    document.getElementById("save-custom-rule-btn").addEventListener("click", () => {
      const name = document.getElementById("cr-name").value.trim();
      const group = document.getElementById("cr-group").value.trim();
      const target = document.getElementById("cr-target").value.trim();
      const access = document.getElementById("cr-access").value.trim();
      const impact = document.getElementById("cr-impact").value.trim();
      if (!name || !group || !target || !access || !impact) return;
      const slug = name.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 32);
      const jitVal = Number(document.getElementById("cr-jit").value || 0);
      appState.blueprint.permissions.push({
        id: `custom-${slug}-${Date.now().toString(36).slice(-4)}`,
        name,
        category: document.getElementById("cr-category").value,
        principal_group: group,
        target,
        access_level: access,
        risk_level: document.getElementById("cr-risk").value,
        enabled: true,
        jit_hours: jitVal > 0 ? jitVal : null,
        plain_english_impact: impact,
        explicitly_denied: document.getElementById("cr-denied").value.trim() || "All other groups and Tier-0 infrastructure remain denied.",
        custom: true,
      });
      modal.classList.add("hidden");
      ["cr-name", "cr-group", "cr-target", "cr-access", "cr-impact", "cr-denied"].forEach((id) => {
        document.getElementById(id).value = "";
      });
      document.getElementById("cr-jit").value = "0";
      renderWizardPermissions();
    });

    document.querySelectorAll("#hardening-preset-btns .filter-pill").forEach((btn) => {
      btn.addEventListener("click", () => {
        const key = btn.dataset.hpreset;
        appState.blueprint.hardening_profile = key;
        if (appState.presets.hardening_presets[key]) {
          appState.blueprint.hardening = JSON.parse(JSON.stringify(appState.presets.hardening_presets[key]));
        }
        renderHardeningGrid();
      });
    });

    document.getElementById("validate-only-btn").addEventListener("click", validateBlueprintApi);
    document.getElementById("export-bundle-btn").addEventListener("click", exportBundleApi);
    document.getElementById("download-zip-btn").addEventListener("click", downloadBundleZipApi);

    document.getElementById("close-drawer-btn").addEventListener("click", () => {
      document.getElementById("blast-drawer-backdrop").classList.add("hidden");
    });
    document.getElementById("blast-drawer-backdrop").addEventListener("click", (e) => {
      if (e.target.id === "blast-drawer-backdrop") {
        document.getElementById("blast-drawer-backdrop").classList.add("hidden");
      }
    });
  }

  init();
})();
