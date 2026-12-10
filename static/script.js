(() => {
  'use strict';

  const state = { history: [], bulkResults: [] };
  const $ = (id) => document.getElementById(id);

  function escapeHtml(value) {
    return String(value ?? '').replace(/[&<>"']/g, (character) => ({
      '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
    })[character]);
  }

  function pct(value, digits = 1) {
    if (value == null || Number.isNaN(Number(value))) return 'N/A';
    return `${Number(value).toFixed(digits)}%`;
  }

  function classifyRisk(result) {
    if (result?.risk_level === 'High') return 'Malicious';
    if (result?.risk_level === 'Medium') return 'Suspicious';
    return 'Safe';
  }

  function toast(message, type = 'success') {
    const region = $('toastRegion');
    if (!region) return;
    const node = document.createElement('div');
    node.className = `toast ${type}`;
    node.setAttribute('role', type === 'error' ? 'alert' : 'status');
    node.textContent = message;
    region.appendChild(node);
    window.setTimeout(() => node.remove(), 3500);
  }

  async function api(url, options = {}) {
    let response;
    try {
      response = await fetch(url, options);
    } catch (error) {
      throw new Error('Unable to reach the ScanGuard server.');
    }

    let data = {};
    try {
      data = await response.json();
    } catch (_) {}

    if (!response.ok) {
      throw new Error(data.error || `Request failed (${response.status})`);
    }
    return data;
  }

  function downloadText(text, filename, type = 'text/csv') {
    const url = URL.createObjectURL(new Blob([text], { type }));
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    link.remove();
    window.setTimeout(() => URL.revokeObjectURL(url), 500);
  }

  function openView(name) {
    const targetName = $(`view-${name}`) ? name : 'overview';
    document.querySelectorAll('.view').forEach((view) => {
      view.classList.toggle('active', view.id === `view-${targetName}`);
    });
    document.querySelectorAll('.nav-item').forEach((item) => {
      item.classList.toggle('active', item.dataset.view === targetName);
      item.setAttribute('aria-current', item.dataset.view === targetName ? 'page' : 'false');
    });

    const titles = {
      overview: 'Overview', scan: 'Threat Scan', bulk: 'Bulk Analysis',
      history: 'Scan History', models: 'Models', feedback: 'Feedback', monitoring: 'Monitoring'
    };
    const breadcrumb = $('breadcrumbTitle');
    if (breadcrumb) breadcrumb.textContent = titles[targetName] || targetName;
    const sidebar = $('sidebar');
    if (sidebar) sidebar.classList.remove('open');

    if (targetName === 'overview') loadOverview();
    if (targetName === 'history') loadHistory();
    if (targetName === 'models') loadModels();
    if (targetName === 'feedback') loadFeedback();
    if (targetName === 'monitoring') loadMonitoring();
  }

  async function loadOverview() {
    const container = $('overviewMetrics');
    if (!container) return;

    try {
      const [metrics, monitoring, feedback, history] = await Promise.all([
        api('/api/metrics').catch(() => null),
        api('/api/monitoring').catch(() => null),
        api('/api/feedback/summary').catch(() => null),
        api('/api/history').catch(() => [])
      ]);

      const o = metrics?.overall || {};
      const m = monitoring || { prediction_count: 0, error_count: 0, average_latency_ms: 'N/A', p95_latency_ms: 'N/A', average_scam_probability: 0, drift: { status: 'unavailable' } };
      container.innerHTML = `
        <article class="metric-card green"><div class="metric-top"><span>Training samples</span><div class="metric-icon">⌁</div></div><strong>${metrics?.samples_total?.toLocaleString() ?? 'N/A'}</strong><small>${metrics?.train_samples?.toLocaleString() ?? 'N/A'} training · ${metrics?.test_samples?.toLocaleString() ?? 'N/A'} test</small></article>
        <article class="metric-card"><div class="metric-top"><span>Model accuracy</span><div class="metric-icon">◎</div></div><strong>${o.accuracy == null ? 'N/A' : pct(o.accuracy * 100)}</strong><small>Held-out test split</small></article>
        <article class="metric-card purple"><div class="metric-top"><span>ROC-AUC</span><div class="metric-icon">◔</div></div><strong>${o.roc_auc == null ? 'N/A' : pct(o.roc_auc * 100)}</strong><small>Cross-validation available</small></article>
        <article class="metric-card cyan"><div class="metric-top"><span>Recent scans</span><div class="metric-icon">⌕</div></div><strong>${Number(m.prediction_count || 0).toLocaleString()}</strong><small>${Number(m.error_count || 0)} recorded errors</small></article>`;

      if ($('modelVersion')) $('modelVersion').textContent = metrics?.model_version || 'Version unavailable';
      const chartItems = [['Accuracy', o.accuracy], ['Precision', o.precision], ['Recall', o.recall], ['F1', o.f1_score], ['ROC-AUC', o.roc_auc], ['PR-AUC', o.pr_auc]];
      if ($('performanceChart')) $('performanceChart').innerHTML = `<div class="bar-chart">${chartItems.map(([label, value]) => `<div class="bar-column"><strong>${value == null ? 'N/A' : pct(value * 100)}</strong><div class="bar-track"><div class="bar-fill" style="height:${value == null ? 0 : Math.max(3, value * 100)}%"></div></div><span>${escapeHtml(label)}</span></div>`).join('')}</div>`;

      if ($('overviewMonitoring')) $('overviewMonitoring').innerHTML = `<div class="health-list"><div class="health-row"><span>Average latency</span><b class="good">${m.average_latency_ms} ms</b></div><div class="health-row"><span>P95 latency</span><b>${m.p95_latency_ms} ms</b></div><div class="health-row"><span>Mean scam probability</span><b>${pct((m.average_scam_probability || 0) * 100)}</b></div><div class="health-row"><span>Drift status</span><b>${escapeHtml(String(m.drift?.status || 'unavailable').replace('_', ' '))}</b></div></div>`;

      const f = feedback || { total: 0, correct: 0, incorrect: 0 };
      const total = f.total || 0;
      const accuracy = total ? Math.round(f.correct / total * 100) : 0;
      if ($('overviewFeedback')) $('overviewFeedback').innerHTML = `<div class="feedback-ring"><div class="ring" style="--ring-angle:${accuracy}%"><strong>${pct(accuracy)}</strong></div><div class="progress-list" style="width:100%"><div class="progress-row"><span>Total feedback</span><div class="progress-track-mini"><i style="width:${total ? 100 : 0}%;background:var(--blue)"></i></div><b>${total}</b></div><div class="progress-row"><span>Correct</span><div class="progress-track-mini"><i style="width:${total ? f.correct / total * 100 : 0}%;background:var(--green)"></i></div><b>${f.correct}</b></div><div class="progress-row"><span>Incorrect</span><div class="progress-track-mini"><i style="width:${total ? f.incorrect / total * 100 : 0}%;background:var(--red)"></i></div><b>${f.incorrect}</b></div></div></div>`;

      renderRecentHistory(Array.isArray(history) ? history : []);
    } catch (error) {
      container.innerHTML = `<div class="empty-state">Overview data is temporarily unavailable.</div>`;
      toast(error.message, 'error');
    }
  }

  function renderRecentHistory(history) {
    const container = $('overviewHistory');
    if (!container) return;
    container.innerHTML = history.length ? `<div class="recent-list">${history.slice(0, 5).map((row) => `<div class="recent-row"><div class="risk-dot ${escapeHtml(String(row.risk_level || 'low').toLowerCase())}"></div><div><p>${escapeHtml(row.text)}</p><small>${escapeHtml(row.timestamp)}</small></div><span class="score-pill">${pct(row.scam_probability)}</span></div>`).join('')}</div>` : '<div class="empty-state">No saved scans yet.</div>';
  }

  function highlightMessage(text, hits) {
    let output = '';
    let position = 0;
    for (const hit of hits || []) {
      if (!Number.isFinite(hit.start) || !Number.isFinite(hit.end) || hit.start < position) continue;
      output += escapeHtml(text.slice(position, hit.start));
      output += `<mark title="${escapeHtml(hit.category)}">${escapeHtml(text.slice(hit.start, hit.end))}</mark>`;
      position = hit.end;
    }
    return output + escapeHtml(text.slice(position));
  }

  function explainBars(items, maxItems = 8) {
    if (!items?.length) return '<div class="empty-state">No explanation features returned.</div>';
    const clean = items.filter((item) => Number.isFinite(Number(item.weight))).slice(0, maxItems);
    if (!clean.length) return '<div class="empty-state">No explanation features returned.</div>';
    const maximum = Math.max(...clean.map((item) => Math.abs(Number(item.weight))), 0.001);
    return clean.map((item) => {
      const weight = Number(item.weight);
      const malicious = weight >= 0;
      return `<div class="explain-row"><span title="${escapeHtml(item.term)}">${escapeHtml(item.term)}</span><div class="explain-bar"><i style="width:${Math.abs(weight) / maximum * 100}%;background:${malicious ? 'var(--red)' : 'var(--green)'}"></i></div><b class="${malicious ? 'malicious' : 'safe'}">${weight >= 0 ? '+' : ''}${weight.toFixed(3)}</b></div>`;
    }).join('');
  }

  async function runScan() {
    const message = $('message');
    const button = $('scanBtn');
    const resultContainer = $('scanResult');
    if (!message || !button || !resultContainer) return;

    const text = message.value.trim();
    if (!text) {
      toast('Enter a message before analysis', 'error');
      message.focus();
      return;
    }
    if (text.length < 4) {
      toast('Message must contain at least 4 characters', 'error');
      message.focus();
      return;
    }

    button.disabled = true;
    button.innerHTML = '<span>◌</span> Analyzing…';
    resultContainer.innerHTML = '<div class="empty-result"><div class="empty-icon">◌</div><h2>Analyzing threat signals</h2><p>Running text, URL, language and engineered feature analysis…</p></div>';

    try {
      const result = await api('/api/scan', {
        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ text })
      });
      renderScanResult(result, text);
      toast('Threat analysis completed');
    } catch (error) {
      resultContainer.innerHTML = `<div class="empty-result"><div class="empty-icon danger">!</div><h2>Analysis unavailable</h2><p>${escapeHtml(error.message)}</p></div>`;
      toast(error.message, 'error');
    } finally {
      button.disabled = false;
      button.innerHTML = '<span>⌕</span> Run analysis';
    }
  }

  function renderScanResult(result, text) {
    const container = $('scanResult');
    if (!container) return;
    const classification = classifyRisk(result);
    const riskClass = classification === 'Malicious' ? 'malicious' : classification === 'Suspicious' ? 'suspicious' : 'safe';
    const gaugeColor = classification === 'Malicious' ? 'var(--red)' : classification === 'Suspicious' ? 'var(--amber)' : 'var(--green)';
    const score = Number(result.scam_probability || 0);
    const intel = result.url_intelligence || {};
    const urls = intel.urls || [];
    const hinglish = result.hinglish_analysis || {};
    const unicode = result.unicode_analysis || {};

    container.innerHTML = `<div class="result-hero"><div class="risk-gauge" style="--gauge-angle:${score * 3.6}deg;--gauge-color:${gaugeColor}"><div><strong>${score.toFixed(0)}</strong><span>/ 100</span></div></div><div><span class="tag ${classification === 'Malicious' ? 'red' : classification === 'Suspicious' ? 'neutral' : 'green'}">${classification.toUpperCase()}</span><h2 class="${riskClass}">${classification}</h2><p>${escapeHtml(result.label)} · ${escapeHtml(result.risk_level)} risk</p></div></div><div class="result-tabs"><button class="result-tab active" data-result-tab="indicators">Indicators</button><button class="result-tab" data-result-tab="lime">LIME</button><button class="result-tab" data-result-tab="shap">SHAP</button><button class="result-tab" data-result-tab="url">Threat Intel</button></div><div class="result-panel active" data-result-panel="indicators"><h3>Highlighted message</h3><div class="phrases">${highlightMessage(text, result.suspicious_phrases)}</div><div class="intelligence-grid"><div class="intel-item"><span>Likely Hinglish</span><b>${hinglish.likely_hinglish ? 'Yes' : 'No'}</b></div><div class="intel-item"><span>Hinglish terms</span><b>${escapeHtml((hinglish.hinglish_terms || []).join(', ') || 'None')}</b></div><div class="intel-item"><span>Unicode signals</span><b>${Array.isArray(unicode) && unicode.length ? unicode.map((item) => escapeHtml(item.type)).join(', ') : 'None'}</b></div><div class="intel-item"><span>Detected URLs</span><b>${intel.url_count || 0}</b></div></div><div class="feedback-actions"><button class="secondary-btn feedback-btn" data-label="safe">Mark safe</button><button class="primary-btn feedback-btn" data-label="scam">Mark scam</button></div></div><div class="result-panel" data-result-panel="lime">${explainBars(result.lime_explanation)}</div><div class="result-panel" data-result-panel="shap">${explainBars(result.shap_explanation)}</div><div class="result-panel" data-result-panel="url">${urls.length ? urls.map((url) => `<div class="intel-item" style="margin-bottom:8px"><span>${escapeHtml(url.domain || url.url)}</span><b>${url.is_http ? 'HTTP link' : 'Secure scheme'} · Redirects: ${url.redirect_count || 0} · DNS: ${url.dns_resolves === true ? 'Resolved' : url.dns_resolves === false ? 'Not resolved' : 'Unknown'} · Suspicious TLD: ${url.suspicious_tld ? 'Yes' : 'No'}</b></div>`).join('') : '<div class="empty-state">No URLs detected in this message.</div>'}<p style="color:var(--muted)">Provider status: ${escapeHtml(intel.threat_intelligence?.status || 'not_configured')} · URL risk: ${intel.overall_risk || 0}/100</p></div>`;

    container.querySelectorAll('.result-tab').forEach((tab) => tab.addEventListener('click', () => {
      container.querySelectorAll('.result-tab').forEach((item) => item.classList.toggle('active', item === tab));
      container.querySelectorAll('.result-panel').forEach((panel) => panel.classList.toggle('active', panel.dataset.resultPanel === tab.dataset.resultTab));
    }));

    container.querySelectorAll('.feedback-btn').forEach((button) => button.addEventListener('click', async () => {
      try {
        await api('/api/feedback', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ scan_id: result.scan_id, predicted_label: classification === 'Malicious' ? 'scam' : 'safe', expected_label: button.dataset.label, comment: '' }) });
        button.disabled = true;
        button.textContent = 'Feedback recorded';
        toast('Analyst feedback saved');
      } catch (error) {
        toast(error.message, 'error');
      }
    }));
  }

  async function runBulk(file) {
    if (!file || !file.name.toLowerCase().endsWith('.csv')) {
      toast('Choose a CSV file', 'error');
      return;
    }
    const progress = $('bulkProgress');
    if (progress) progress.classList.remove('hidden');
    const status = $('bulkStatus');
    const count = $('bulkCount');
    const bar = $('bulkBar');
    if (status) status.textContent = 'Uploading CSV…';
    if (count) count.textContent = '10%';
    if (bar) bar.style.width = '10%';

    const form = new FormData();
    form.append('file', file);
    try {
      if (status) status.textContent = 'Analyzing rows…';
      if (count) count.textContent = '65%';
      if (bar) bar.style.width = '65%';
      const data = await api('/api/bulk', { method: 'POST', body: form });
      state.bulkResults = data.results || [];
      if (status) status.textContent = 'Analysis complete';
      if (count) count.textContent = '100%';
      if (bar) bar.style.width = '100%';
      renderBulkResults(state.bulkResults);
      if ($('exportBulk')) $('exportBulk').disabled = false;
      toast(`${data.count} rows analyzed`);
    } catch (error) {
      if (status) status.textContent = 'Analysis failed';
      if (count) count.textContent = '0%';
      if (bar) bar.style.width = '0%';
      toast(error.message, 'error');
    }
  }

  function renderBulkResults(rows) {
    if ($('bulkTitle')) $('bulkTitle').textContent = `${rows.length} analyzed records`;
    const container = $('bulkResults');
    if (!container) return;
    container.innerHTML = rows.length ? `<div class="tablewrap"><table class="data-table"><thead><tr><th>Classification</th><th>Score</th><th>Risk</th><th>URL risk</th><th>Message</th></tr></thead><tbody>${rows.map((row) => { const classification = classifyRisk(row); return `<tr><td class="${classification === 'Malicious' ? 'malicious' : classification === 'Suspicious' ? 'suspicious' : 'safe'}">${classification}</td><td>${pct(row.scam_probability)}</td><td>${escapeHtml(row.risk_level)}</td><td>${row.url_intelligence?.overall_risk || 0}</td><td class="message-cell">${escapeHtml(row.text)}</td></tr>`; }).join('')}</tbody></table></div>` : '<div class="empty-state">No valid rows were found in the CSV.</div>';
  }

  async function loadHistory() {
    try {
      const rows = await api('/api/history');
      state.history = rows;
      renderHistory(rows);
    } catch (error) {
      if ($('historyTable')) $('historyTable').innerHTML = `<div class="empty-state">${escapeHtml(error.message)}</div>`;
    }
  }

  function renderHistory(rows) {
    const container = $('historyTable');
    if (!container) return;
    container.innerHTML = rows.length ? `<div class="tablewrap"><table class="data-table"><thead><tr><th>Timestamp</th><th>Classification</th><th>Probability</th><th>Risk</th><th>Message</th></tr></thead><tbody>${rows.map((row) => { const classification = row.risk_level === 'High' ? 'Malicious' : row.risk_level === 'Medium' ? 'Suspicious' : 'Safe'; return `<tr><td>${escapeHtml(row.timestamp)}</td><td class="${classification === 'Malicious' ? 'malicious' : classification === 'Suspicious' ? 'suspicious' : 'safe'}">${classification}</td><td>${pct(row.scam_probability)}</td><td>${escapeHtml(row.risk_level)}</td><td class="message-cell">${escapeHtml(row.text)}</td></tr>`; }).join('')}</tbody></table></div>` : '<div class="empty-state">No saved scans yet.</div>';
  }

  function filterHistory() {
    const search = ($('historySearch')?.value || '').toLowerCase();
    const risk = $('riskFilter')?.value || 'all';
    renderHistory(state.history.filter((row) => (!search || [row.text, row.label, row.risk_level].join(' ').toLowerCase().includes(search)) && (risk === 'all' || row.risk_level === risk)));
  }

  async function loadModels() {
    try {
      const [metrics, comparison] = await Promise.all([api('/api/metrics').catch(() => null), api('/api/model-comparison').catch(() => [])]);
      const o = metrics?.overall || {};
      if ($('modelMetrics')) $('modelMetrics').innerHTML = [['Accuracy', o.accuracy, 'green'], ['Precision', o.precision, ''], ['Recall', o.recall, 'cyan'], ['F1-score', o.f1_score, 'purple']].map(([label, value, type]) => `<article class="metric-card ${type}"><div class="metric-top"><span>${label}</span><div class="metric-icon">◎</div></div><strong>${value == null ? 'N/A' : pct(value * 100)}</strong><small>Held-out test data</small></article>`).join('');
      if ($('modelComparison')) $('modelComparison').innerHTML = comparison.length ? `<div class="tablewrap"><table class="data-table model-table"><thead><tr><th>Model</th><th>Accuracy</th><th>ROC-AUC</th><th>PR-AUC</th></tr></thead><tbody>${comparison.map((row) => `<tr><td>${escapeHtml(row.model)}</td><td><div class="bar-cell"><div class="mini-track"><i style="width:${(row.accuracy || 0) * 100}%"></i></div><b>${pct((row.accuracy || 0) * 100)}</b></div></td><td>${row.roc_auc == null ? 'N/A' : pct(row.roc_auc * 100)}</td><td>${row.pr_auc == null ? 'N/A' : pct(row.pr_auc * 100)}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty-state">No model metrics are available.</div>';
      if ($('evaluationDetails')) $('evaluationDetails').innerHTML = metrics ? `<div class="detail-list"><div class="detail-row"><span>Model version</span><b>${escapeHtml(metrics.model_version || 'N/A')}</b></div><div class="detail-row"><span>Total samples</span><b>${metrics.samples_total}</b></div><div class="detail-row"><span>Train / test</span><b>${metrics.train_samples} / ${metrics.test_samples}</b></div><div class="detail-row"><span>Calibration</span><b>${escapeHtml(metrics.calibration || 'N/A')}</b></div><div class="detail-row"><span>Optimized threshold</span><b>${metrics.optimized_threshold?.toFixed(4) || 'N/A'}</b></div><div class="detail-row"><span>Random seed</span><b>${metrics.training_seed || 42}</b></div></div>` : '<div class="empty-state">Run training to generate evaluation details.</div>';
      const cm = o.confusion_matrix || [];
      if ($('confusionMatrix')) $('confusionMatrix').innerHTML = cm.length === 2 ? `<div class="confusion-grid"><span></span><span>Predicted Safe</span><span>Predicted Scam</span><span>Actual<br>Safe</span><div class="confusion-cell tn">${cm[0][0]}</div><div class="confusion-cell fp">${cm[0][1]}</div><span>Actual<br>Scam</span><div class="confusion-cell fn">${cm[1][0]}</div><div class="confusion-cell tp">${cm[1][1]}</div></div>` : '<div class="empty-state">No confusion matrix is available.</div>';
    } catch (error) {
      toast(error.message, 'error');
    }
  }

  async function loadFeedback() {
    try {
      const [summary, records] = await Promise.all([api('/api/feedback/summary').catch(() => ({ total: 0, correct: 0, incorrect: 0 })), api('/api/feedback').catch(() => [])]);
      const total = summary.total || 0;
      const accuracy = total ? Math.round(summary.correct / total * 100) : 0;
      if ($('feedbackMetrics')) $('feedbackMetrics').innerHTML = [['Total feedback', total, ''], ['Correct classifications', summary.correct, 'green'], ['Incorrect classifications', summary.incorrect, 'danger']].map(([label, value, type]) => `<article class="metric-card ${type}"><div class="metric-top"><span>${label}</span><div class="metric-icon">✓</div></div><strong>${value}</strong><small>${total ? `${accuracy}% analyst agreement` : 'Awaiting analyst input'}</small></article>`).join('');
      if ($('feedbackTable')) $('feedbackTable').innerHTML = records.length ? `<div class="tablewrap"><table class="data-table"><thead><tr><th>Timestamp</th><th>Predicted</th><th>Expected</th><th>Scan ID</th><th>Comment</th></tr></thead><tbody>${records.map((row) => `<tr><td>${escapeHtml(row.timestamp)}</td><td>${escapeHtml(row.predicted_label)}</td><td>${escapeHtml(row.expected_label)}</td><td>${escapeHtml(row.scan_id || '—')}</td><td>${escapeHtml(row.comment || '—')}</td></tr>`).join('')}</tbody></table></div>` : '<div class="empty-state">No analyst feedback has been recorded.</div>';
    } catch (error) {
      if ($('feedbackTable')) $('feedbackTable').innerHTML = `<div class="empty-state">${escapeHtml(error.message)}</div>`;
    }
  }

  async function loadMonitoring() {
    try {
      const data = await api('/api/monitoring');
      if ($('monitoringMetrics')) $('monitoringMetrics').innerHTML = [['Prediction count', data.prediction_count, '', '⌁'], ['Success count', data.success_count, 'green', '✓'], ['Average latency', `${data.average_latency_ms} ms`, 'cyan', '◷'], ['Recorded errors', data.error_count, 'danger', '!']].map(([label, value, type, icon]) => `<article class="metric-card ${type}"><div class="metric-top"><span>${label}</span><div class="metric-icon">${icon}</div></div><strong>${value}</strong><small>Live process telemetry</small></article>`).join('');
      if ($('latencyPanel')) $('latencyPanel').innerHTML = `<div class="progress-list"><div class="progress-row"><span>Average latency</span><div class="progress-track-mini"><i style="width:${Math.min(100, data.average_latency_ms / 10)}%;background:var(--cyan)"></i></div><b>${data.average_latency_ms} ms</b></div><div class="progress-row"><span>P95 latency</span><div class="progress-track-mini"><i style="width:${Math.min(100, data.p95_latency_ms / 10)}%;background:var(--purple)"></i></div><b>${data.p95_latency_ms} ms</b></div><div class="progress-row"><span>Success rate</span><div class="progress-track-mini"><i style="width:${data.prediction_count ? data.success_count / data.prediction_count * 100 : 0}%;background:var(--green)"></i></div><b>${data.prediction_count ? Math.round(data.success_count / data.prediction_count * 100) : 0}%</b></div></div>`;
      if ($('driftPanel')) $('driftPanel').innerHTML = `<div class="detail-list"><div class="detail-row"><span>Drift status</span><b class="${data.drift.status === 'normal' ? 'safe' : ''}">${escapeHtml(data.drift.status.replace('_', ' '))}</b></div><div class="detail-row"><span>Sample size</span><b>${data.drift.sample_size}</b></div><div class="detail-row"><span>Baseline probability</span><b>${pct(data.drift.baseline * 100)}</b></div><div class="detail-row"><span>Recent events</span><b>${data.recent_event_count}</b></div></div>`;
    } catch (error) {
      if ($('monitoringMetrics')) $('monitoringMetrics').innerHTML = `<div class="empty-state">${escapeHtml(error.message)}</div>`;
    }
  }

  function initialize() {
    document.querySelectorAll('.nav-item').forEach((item) => {
      item.addEventListener('click', () => openView(item.dataset.view));
    });
    document.querySelectorAll('[data-open-view]').forEach((item) => {
      item.addEventListener('click', () => openView(item.dataset.openView));
    });

    if ($('mobileMenu')) $('mobileMenu').addEventListener('click', () => $('sidebar')?.classList.toggle('open'));
    if ($('message')) $('message').addEventListener('input', (event) => {
      if ($('charCount')) $('charCount').textContent = `${event.target.value.length.toLocaleString()} / 10,000`;
    });

    document.querySelectorAll('.sample-btn').forEach((button) => button.addEventListener('click', () => {
      const samples = {
        urgent: 'URGENT: Your bank account is blocked. Verify your OTP immediately at http://192.168.1.2/login.',
        hinglish: 'Aapka account band ho gaya hai. Turant OTP aur PIN verify karne ke liye is link par click karo.',
        safe: 'Your monthly bank statement is available in the official mobile application. No action is required.'
      };
      if ($('message')) {
        $('message').value = samples[button.dataset.sample] || '';
        $('message').dispatchEvent(new Event('input'));
      }
    }));

    if ($('scanBtn')) $('scanBtn').addEventListener('click', runScan);

    const dropZone = $('dropZone');
    if (dropZone) {
      ['dragenter', 'dragover'].forEach((eventName) => dropZone.addEventListener(eventName, (event) => {
        event.preventDefault();
        dropZone.classList.add('drag');
      }));
      ['dragleave', 'drop'].forEach((eventName) => dropZone.addEventListener(eventName, (event) => {
        event.preventDefault();
        dropZone.classList.remove('drag');
      }));
      dropZone.addEventListener('drop', (event) => {
        const file = event.dataTransfer?.files?.[0];
        if (file) runBulk(file);
      });
    }
    if ($('csvFile')) $('csvFile').addEventListener('change', (event) => {
      if (event.target.files?.[0]) runBulk(event.target.files[0]);
    });

    if ($('exportBulk')) $('exportBulk').addEventListener('click', () => {
      if (!state.bulkResults.length) return;
      const header = 'message,label,scam_probability,risk,url_risk';
      const lines = state.bulkResults.map((row) => [row.text, row.label, row.scam_probability, row.risk_level, row.url_intelligence?.overall_risk || 0].map((value) => `"${String(value).replaceAll('"', '""')}"`).join(','));
      downloadText([header, ...lines].join('\n'), 'ScanGuard_Bulk_Results.csv');
      toast('Bulk report downloaded');
    });

    if ($('historySearch')) $('historySearch').addEventListener('input', filterHistory);
    if ($('riskFilter')) $('riskFilter').addEventListener('change', filterHistory);
    if ($('downloadReport')) $('downloadReport').addEventListener('click', () => window.open('/api/report', '_blank'));
    if ($('refreshMonitoring')) $('refreshMonitoring').addEventListener('click', () => { loadMonitoring(); toast('Monitoring refreshed'); });
    if ($('refreshAll')) $('refreshAll').addEventListener('click', () => { loadOverview(); toast('Dashboard refreshed'); });

    document.documentElement.classList.add('javascript-ready');
    loadOverview();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', initialize, { once: true });
  } else {
    initialize();
  }
})();
