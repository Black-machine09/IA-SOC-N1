(() => {
  "use strict";

  const API_BASE = (window.SOC_TRIAGE_CONFIG?.apiBaseUrl ?? "").replace(/\/$/, "");
  const state = { alerts: [], selectedId: null, triageById: new Map(), triagedThisSession: new Set(), loadingTriage: false };
  const $ = (selector) => document.querySelector(selector);

  const classificationLabels = {
    TRUE_POSITIVE: "Verdadeiro positivo",
    FALSE_POSITIVE: "Falso positivo",
    SUSPICIOUS: "Suspeito",
    INSUFFICIENT_DATA: "Dados insuficientes",
  };
  const severityLabels = { CRITICAL: "Crítica", HIGH: "Alta", MEDIUM: "Média", LOW: "Baixa" };
  const eventLabels = {
    authentication_failure_burst: "Rajada de falhas de autenticação",
    authentication_success_after_failures: "Login bem-sucedido após falhas",
    process_creation: "Execução de processo",
    impossible_travel: "Viagem impossível",
    network_port_scan: "Scan de portas de rede",
  };

  function escapeHtml(value) {
    return String(value ?? "").replace(/[&<>"']/g, (char) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
    })[char]);
  }

  function formatDate(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "Data não disponível";
    return new Intl.DateTimeFormat("pt-PT", { dateStyle: "medium", timeStyle: "short" }).format(date);
  }

  function severityBand(score) {
    if (score >= 80) return "critical";
    if (score >= 60) return "high";
    if (score >= 30) return "medium";
    return "low";
  }

  function setApiStatus(online, message) {
    const status = $("#api-status");
    status.classList.toggle("online", online);
    status.classList.toggle("offline", !online);
    $("#api-status-label").textContent = message;
  }

  async function apiRequest(path, options = {}) {
    const response = await fetch(`${API_BASE}${path}`, {
      ...options,
      headers: { Accept: "application/json", ...(options.headers || {}) },
    });
    if (!response.ok) {
      let message = `A API respondeu com HTTP ${response.status}.`;
      try {
        const body = await response.json();
        if (body.detail) message = body.detail;
      } catch (_) { /* Use the status message if the response is not JSON. */ }
      throw new Error(message);
    }
    return response.json();
  }

  function visibleAlerts() {
    const query = $("#search-input").value.trim().toLocaleLowerCase("pt-PT");
    const severity = $("#severity-filter").value;
    return state.alerts.filter((alert) => {
      const text = [alert.alert_id, alert.rule_name, alert.username, alert.hostname, alert.source, alert.event_type].join(" ").toLocaleLowerCase("pt-PT");
      if (query && !text.includes(query)) return false;
      const band = severityBand(alert.severity);
      if (severity === "high" && !["high", "critical"].includes(band)) return false;
      if (severity === "medium" && band !== "medium") return false;
      if (severity === "low" && band !== "low") return false;
      return true;
    });
  }

  function renderMetrics() {
    const high = state.alerts.filter((alert) => alert.severity >= 60).length;
    const sources = new Set(state.alerts.map((alert) => alert.source)).size;
    const hasWazuh = state.alerts.some((alert) => alert.source === "Wazuh");
    $("#metric-total").textContent = state.alerts.length;
    $("#metric-high").textContent = high;
    $("#metric-sources").textContent = sources;
    $("#metric-triaged").textContent = state.triagedThisSession.size;
    $("#nav-alert-count").textContent = state.alerts.length;
    $("#data-source-label").textContent = hasWazuh ? "LABORATÓRIO + WAZUH" : "DADOS DE LABORATÓRIO";
    $("#source-legend-label").textContent = hasWazuh ? "Origem: laboratório e Wazuh" : "Origem de laboratório";
  }

  function renderAlertList() {
    const list = $("#alert-list");
    const alerts = visibleAlerts();
    $("#feed-count").textContent = alerts.length;
    $("#list-footer-text").textContent = `${alerts.length} de ${state.alerts.length} alertas`;

    if (!alerts.length) {
      list.innerHTML = '<div class="no-results"><span>⌕</span><strong>Nenhum alerta encontrado</strong><small>Tenta ajustar a pesquisa ou o filtro.</small></div>';
      return;
    }

    list.innerHTML = alerts.map((alert) => {
      const band = severityBand(alert.severity);
      const selected = alert.alert_id === state.selectedId;
      const triaged = state.triageById.has(alert.alert_id);
      const event = eventLabels[alert.event_type] || alert.event_type.replaceAll("_", " ");
      const context = [alert.username, alert.hostname].filter(Boolean).join(" · ") || alert.source;
      return `<button class="alert-row ${selected ? "selected" : ""}" type="button" data-alert-id="${escapeHtml(alert.alert_id)}" aria-pressed="${selected}">
        <span class="severity-rail ${band}"></span>
        <span class="alert-row-main">
          <span class="alert-row-top"><span class="alert-id">${escapeHtml(alert.alert_id)}</span><span class="row-time">${escapeHtml(formatDate(alert.timestamp))}</span></span>
          <span class="alert-name">${escapeHtml(alert.rule_name)}</span>
          <span class="alert-row-bottom"><span class="alert-event">${escapeHtml(event)}</span><span class="row-dot">·</span><span class="alert-context">${escapeHtml(context)}</span></span>
        </span>
        <span class="row-right"><span class="source-severity ${band}">${alert.severity}</span>${triaged ? '<span class="row-triaged" title="Triagem disponível">✓</span>' : '<span class="row-chevron">›</span>'}</span>
      </button>`;
    }).join("");

    list.querySelectorAll("[data-alert-id]").forEach((button) => {
      button.addEventListener("click", () => selectAlert(button.dataset.alertId));
    });
  }

  function renderEmptyDetail(title, message) {
    $("#alert-detail").innerHTML = `<div class="empty-detail"><div class="empty-illustration" aria-hidden="true"><span class="empty-ring ring-one"></span><span class="empty-ring ring-two"></span><span class="empty-shield">⌁</span></div><h2>${escapeHtml(title)}</h2><p>${escapeHtml(message)}</p></div>`;
  }

  function renderDetail() {
    const alert = state.alerts.find((item) => item.alert_id === state.selectedId);
    if (!alert) {
      renderEmptyDetail("Seleciona um alerta", "Escolhe um alerta na lista para explorar os detalhes e executar uma triagem.");
      return;
    }

    const band = severityBand(alert.severity);
    const result = state.triageById.get(alert.alert_id);
    const event = eventLabels[alert.event_type] || alert.event_type.replaceAll("_", " ");
    const indicator = (label, value) => `<div class="indicator"><span>${label}</span><strong>${escapeHtml(value || "Não disponível")}</strong></div>`;

    $("#alert-detail").innerHTML = `<div class="detail-scroll">
      <div class="detail-topline"><div><div class="section-kicker">DETALHE DO ALERTA</div><span class="detail-alert-id">${escapeHtml(alert.alert_id)}</span></div><span class="source-pill">${escapeHtml(alert.source)}</span></div>
      <h2 class="detail-title">${escapeHtml(alert.rule_name)}</h2>
      <div class="detail-subtitle">${escapeHtml(event)}</div>

      <div class="source-score-card">
        <div class="source-score-copy"><span>SEVERIDADE DA ORIGEM</span><strong>${alert.severity}<small> / 100</small></strong><em>Valor reportado pelo alerta; não é o risco calculado.</em></div>
        <div class="source-score-meter ${band}" style="--score:${Math.max(0, Math.min(100, Number(alert.severity) || 0))}" role="img" aria-label="Severidade da origem ${alert.severity} de 100"><span>${alert.severity}</span></div>
      </div>

      <div class="detail-section"><div class="detail-section-heading"><h3>Contexto observado</h3><span class="observed-tag"><i></i> DO ALERTA</span></div>
        <div class="indicator-grid">${indicator("Utilizador", alert.username)}${indicator("Ativo", alert.hostname)}${indicator("IP de origem", alert.source_ip)}${indicator("IP de destino", alert.destination_ip)}${indicator("Regra", alert.rule_id)}${indicator("Data", formatDate(alert.timestamp))}</div>
      </div>

      <div class="triage-action-card">
        <div class="action-copy"><span class="action-spark">✦</span><div><strong>${result ? "Triagem concluída" : "Pronto para analisar"}</strong><p>${result ? "O backend devolve o último resultado persistido." : alert.source === "Wazuh" ? "Executa a triagem SOC N1 sobre o alerta recebido do Wazuh." : "Executa o pipeline SOC N1 com evidências do cenário."}</p></div></div>
        <button class="triage-button" id="run-triage" type="button" ${state.loadingTriage ? "disabled" : ""}>
          ${state.loadingTriage ? '<span class="button-spinner"></span> A analisar…' : result ? '<span>↻</span> Consultar resultado' : '<span>✦</span> Executar triagem'}
        </button>
      </div>

      ${result ? renderTriageResult(result) : `<div class="analysis-placeholder"><span class="placeholder-lock">◈</span><span>O resultado de risco, classificação e MITRE aparece aqui depois da triagem.</span></div>`}
      <div class="detail-disclaimer"><span>ⓘ</span><span>Esta análise é assistiva. Nenhuma ação de resposta é executada automaticamente.</span></div>
    </div>`;

    $("#run-triage").addEventListener("click", () => runTriage(alert.alert_id));
  }

  function renderTriageResult(result) {
    const classification = result.classification || "INSUFFICIENT_DATA";
    const classLabel = classificationLabels[classification] || classification;
    const riskBand = severityBand(result.risk_score);
    const mitre = result.mitre_attack || [];
    const evidence = result.evidence || [];
    const actions = result.recommended_actions || [];
    const missing = result.missing_information || [];
    return `<section class="result-section" aria-label="Resultado da triagem">
      <div class="result-heading"><div><div class="section-kicker">RESULTADO DA ANÁLISE</div><h3>Decisão explicável</h3></div><span class="confidence-pill confidence-${String(result.confidence || "low").toLowerCase()}">Confiança ${escapeHtml(result.confidence || "—")}</span></div>
      <div class="result-summary-card ${riskBand}">
        <div class="risk-score-block"><div class="risk-ring ${riskBand}" style="--score:${Math.max(0, Math.min(100, Number(result.risk_score) || 0))}"><span>${escapeHtml(result.risk_score)}</span></div><div><span class="result-label">RISK SCORE</span><strong class="risk-severity ${riskBand}">${escapeHtml(severityLabels[result.severity] || result.severity)}</strong></div></div>
        <div class="classification-block"><span class="result-label">CLASSIFICAÇÃO</span><strong class="classification-badge ${classification.toLowerCase()}">${escapeHtml(classLabel)}</strong>${result.escalate_to_n2 ? '<span class="escalation-flag">Escalonamento N2 recomendado</span>' : '<span class="no-escalation">Sem escalonamento N2 recomendado</span>'}</div>
      </div>
      <div class="summary-copy"><span class="summary-mark">“</span><p>${escapeHtml(result.summary || "Sem resumo disponível.")}</p></div>
      ${result.escalation_reason ? `<div class="escalation-reason"><strong>Motivo do escalonamento</strong><p>${escapeHtml(result.escalation_reason)}</p></div>` : ""}
      <div class="result-columns">
        <div class="result-subsection"><div class="subsection-title"><span class="subsection-icon evidence-icon">⌕</span><h4>Evidências <small>${evidence.length}</small></h4></div>${evidence.length ? `<ul class="evidence-list">${evidence.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul>` : '<p class="muted-empty">Sem eventos correlacionados disponíveis.</p>'}</div>
        <div class="result-subsection"><div class="subsection-title"><span class="subsection-icon mitre-icon">◇</span><h4>MITRE ATT&amp;CK <small>${mitre.length}</small></h4></div>${mitre.length ? `<div class="mitre-list">${mitre.map((item) => `<div class="mitre-item"><span class="mitre-id">${escapeHtml(item.technique_id)}</span><div><strong>${escapeHtml(item.name)}</strong><small>${escapeHtml(item.tactic)}</small></div></div>`).join("")}</div>` : '<p class="muted-empty">Nenhuma técnica mapeada com evidência suficiente.</p>'}</div>
      </div>
      <div class="result-subsection actions-subsection"><div class="subsection-title"><span class="subsection-icon actions-icon">↗</span><h4>Próximos passos sugeridos</h4></div>${actions.length ? `<ul class="actions-list">${actions.map((item) => `<li><span>→</span>${escapeHtml(item)}</li>`).join("")}</ul>` : '<p class="muted-empty">Sem recomendações disponíveis.</p>'}</div>
      ${missing.length ? `<details class="missing-details"><summary>Informação em falta <span>${missing.length}</span></summary><ul>${missing.map((item) => `<li>${escapeHtml(item)}</li>`).join("")}</ul></details>` : ""}
    </section>`;
  }

  function selectAlert(alertId) {
    state.selectedId = alertId;
    renderAlertList();
    renderDetail();
    if (window.innerWidth < 980) $("#alert-detail").scrollIntoView({ behavior: "smooth", block: "start" });
  }

  async function runTriage(alertId) {
    if (state.loadingTriage) return;
    state.loadingTriage = true;
    renderDetail();
    try {
      const result = await apiRequest(`/api/v1/alerts/${encodeURIComponent(alertId)}/triage`, { method: "POST" });
      state.triageById.set(alertId, result);
      state.triagedThisSession.add(alertId);
      renderMetrics();
      renderAlertList();
      renderDetail();
      showToast("Triagem concluída com sucesso.", "success");
    } catch (error) {
      state.loadingTriage = false;
      renderDetail();
      showToast(`Não foi possível executar a triagem: ${error.message}`, "error");
      return;
    }
    state.loadingTriage = false;
    renderDetail();
  }

  async function loadAlerts() {
    const refresh = $("#refresh-button");
    refresh.classList.add("spinning");
    try {
      const [health, alerts] = await Promise.all([apiRequest("/health"), apiRequest("/api/v1/alerts")]);
      if (health.status !== "ok" || !Array.isArray(alerts)) throw new Error("Resposta inesperada do backend.");
      state.alerts = alerts;
      if (!state.alerts.some((item) => item.alert_id === state.selectedId)) state.selectedId = state.alerts[0]?.alert_id || null;
      setApiStatus(true, "API ligada");
      renderMetrics();
      renderAlertList();
      renderDetail();
    } catch (error) {
      state.alerts = [];
      state.selectedId = null;
      setApiStatus(false, "API indisponível");
      $("#metric-total").textContent = "—";
      $("#metric-high").textContent = "—";
      $("#metric-sources").textContent = "—";
      $("#feed-count").textContent = "0";
      $("#nav-alert-count").textContent = "0";
      $("#alert-list").innerHTML = `<div class="error-state"><span class="error-mark">!</span><strong>Não foi possível ligar ao backend</strong><p>${escapeHtml(error.message)} Confirma se a API está ativa em ${escapeHtml(API_BASE)}.</p><button id="retry-button" type="button">Tentar novamente</button></div>`;
      $("#retry-button").addEventListener("click", loadAlerts);
      $("#list-footer-text").textContent = "Backend sem ligação";
      renderEmptyDetail("Backend não disponível", "Inicia a API e tenta atualizar os alertas.");
    } finally {
      refresh.classList.remove("spinning");
    }
  }

  let toastTimer;
  function showToast(message, type = "success") {
    const toast = $("#toast");
    toast.textContent = message;
    toast.className = `toast visible ${type}`;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => { toast.className = "toast"; }, 3800);
  }

  $("#search-input").addEventListener("input", renderAlertList);
  $("#severity-filter").addEventListener("change", renderAlertList);
  $("#refresh-button").addEventListener("click", loadAlerts);
  loadAlerts();
})();
