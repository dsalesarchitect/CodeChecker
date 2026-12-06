const $ = (id) => document.getElementById(id);

const state = {
  repoData: null,
  pollTimer: null,
  report: null,
  sevFilter: 'all',
  hideInfo: true,
};

function esc(s) {
  return String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function fmtBytes(n) {
  if (!n && n !== 0) return '';
  if (n < 1024) return `${n} B`;
  if (n < 1048576) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1048576).toFixed(2)} MB`;
}

function showError(msg) {
  const el = $('inputError');
  if (!msg) { el.classList.add('hidden'); el.textContent = ''; return; }
  el.textContent = msg;
  el.classList.remove('hidden');
}

async function api(url, opts) {
  const res = await fetch(url, opts);
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

// Tabs
document.querySelectorAll('.tab').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.tab').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    const mode = btn.dataset.mode;
    $('githubPane').classList.toggle('hidden', mode !== 'github');
    $('localPane').classList.toggle('hidden', mode !== 'local');
    showError('');
  });
});

// Source vs Release toggle
document.querySelectorAll('input[name="what"]').forEach((r) => {
  r.addEventListener('change', () => {
    const isRel = document.querySelector('input[name="what"]:checked').value === 'release';
    $('sourceOpts').classList.toggle('hidden', isRel);
    $('releaseOpts').classList.toggle('hidden', !isRel);
  });
});

function renderReleaseAssets() {
  const idx = Number($('releaseSelect').value);
  const rel = state.repoData?.releases?.[idx];
  if (!rel) return;
  const date = rel.publishedAt ? new Date(rel.publishedAt).toLocaleDateString() : '';
  $('releaseMeta').textContent = `${rel.assets.length} asset(s) · published ${date}${rel.author ? ` by ${rel.author}` : ''}${rel.prerelease ? ' · pre-release' : ''}`;
  const preAsset = state.repoData?.ref?.assetName;
  const list = $('assetList');
  if (!rel.assets.length) {
    list.innerHTML = '<div class="muted small">This release has no uploaded assets (only source archive).</div>';
    return;
  }
  list.innerHTML = rel.assets.map((a) => {
    const isMeta = /(?:sha256|checksum|sums|\.sig|\.asc|\.pem|\.sbom|\.intoto\.jsonl|\.minisig)$/i.test(a.name);
    const checked = preAsset ? a.name === preAsset : !isMeta;
    return `<div class="asset-item">
      <label><input type="checkbox" class="asset-cb" value="${esc(a.id)}" ${checked ? 'checked' : ''}> <span>${esc(a.name)}</span></label>
      <span class="asset-size">${fmtBytes(a.size)}</span>
    </div>`;
  }).join('');
}

$('releaseSelect').addEventListener('change', renderReleaseAssets);

// Load repo metadata + releases
$('repoForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  showError('');
  const btn = $('btnLoad');
  btn.disabled = true;
  btn.textContent = 'Loading…';
  try {
    const data = await api(`/api/repo?repo=${encodeURIComponent($('repoInput').value.trim())}`);
    state.repoData = data;
    const r = data.repo;
    $('repoCard').innerHTML = `
      ${r.owner?.avatar ? `<img src="${esc(r.owner.avatar)}" alt="">` : ''}
      <div>
        <h3><a href="${esc(r.htmlUrl)}" target="_blank" rel="noreferrer">${esc(r.fullName)}</a></h3>
        <div class="small muted">${esc(r.description || 'No description')}</div>
        <div class="repo-meta">
          <span>★ ${r.stars.toLocaleString()}</span>
          <span>Forks: ${r.forks.toLocaleString()}</span>
          <span>Default: ${esc(r.defaultBranch)}</span>
          <span>Created: ${new Date(r.createdAt).toLocaleDateString()}</span>
          ${r.license ? `<span>License: ${esc(r.license)}</span>` : ''}
          ${r.fork ? '<span>Fork</span>' : ''}
          ${r.archived ? '<span>Archived</span>' : ''}
        </div>
      </div>`;
    $('refInput').placeholder = r.defaultBranch || 'main';
    $('refInput').value = data.ref?.ref || '';

    const sel = $('releaseSelect');
    if (data.releases.length) {
      sel.innerHTML = data.releases.map((rel, i) => `<option value="${i}">${esc(rel.tag)} — ${esc(rel.name)} (${rel.assets.length} assets)</option>`).join('');
      if (data.ref?.tag) {
        const idx = data.releases.findIndex((x) => x.tag === data.ref.tag);
        if (idx >= 0) sel.value = String(idx);
      }
      renderReleaseAssets();
    } else {
      sel.innerHTML = '<option value="-1">No releases published</option>';
      $('releaseMeta').textContent = '';
      $('assetList').innerHTML = '<div class="muted small">No releases found in this repository.</div>';
    }

    if (data.ref?.tag || data.ref?.assetName) {
      document.querySelector('input[name="what"][value="release"]').checked = true;
      $('sourceOpts').classList.add('hidden');
      $('releaseOpts').classList.remove('hidden');
    } else {
      document.querySelector('input[name="what"][value="source"]').checked = true;
      $('sourceOpts').classList.remove('hidden');
      $('releaseOpts').classList.add('hidden');
    }

    $('repoBox').classList.remove('hidden');
  } catch (err) {
    showError(err.message);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Load';
  }
});

// Start GitHub scan
$('btnScan').addEventListener('click', async () => {
  showError('');
  const what = document.querySelector('input[name="what"]:checked').value;
  const payload = { mode: what, repo: $('repoInput').value.trim() };
  if (what === 'source') {
    const ref = $('refInput').value.trim();
    if (ref) payload.ref = ref;
  } else {
    const idx = Number($('releaseSelect').value);
    const rel = state.repoData?.releases?.[idx];
    if (!rel) return showError('No release selected.');
    payload.tag = rel.tag;
    payload.assetIds = [...document.querySelectorAll('.asset-cb:checked')].map((c) => c.value);
    payload.includeSource = $('includeSource').checked;
    if (!payload.assetIds.length && !payload.includeSource) return showError('Select at least one release asset or check "Also scan this release\'s source code".');
  }
  await launchScan(payload);
});

// Start Local scan (path)
$('localForm').addEventListener('submit', async (e) => {
  e.preventDefault();
  showError('');
  const p = $('localInput').value.trim();
  if (!p) return showError('Enter a local file or folder path.');
  await launchScan({ mode: 'local', path: p });
});

// Drag & drop / file picker local upload scan
async function uploadAndScan(file) {
  if (!file) return;
  showError('');
  clearInterval(state.pollTimer);
  $('reportSection').classList.add('hidden');
  $('progressCard').classList.remove('hidden');
  $('progressTitle').textContent = `Loading ${file.name}…`;
  $('progressPct').textContent = '0%';
  $('progressBar').style.width = '0%';
  $('progressLog').innerHTML = '';
  try {
    const { id } = await api('/api/upload', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/octet-stream',
        'X-Filename': encodeURIComponent(file.name),
      },
      body: file,
    });
    pollJob(id);
  } catch (err) {
    $('progressCard').classList.add('hidden');
    showError(err.message);
  }
}

$('btnChooseFile').addEventListener('click', () => $('filePicker').click());
$('filePicker').addEventListener('change', (e) => {
  const f = e.target.files?.[0];
  e.target.value = '';
  uploadAndScan(f);
});
const dz = $('dropZone');
dz.addEventListener('dragover', (e) => { e.preventDefault(); dz.classList.add('dragover'); });
dz.addEventListener('dragleave', () => dz.classList.remove('dragover'));
dz.addEventListener('drop', (e) => {
  e.preventDefault();
  dz.classList.remove('dragover');
  uploadAndScan(e.dataTransfer?.files?.[0]);
});

function pollJob(id) {
  let since = 0;
  state.pollTimer = setInterval(async () => {
    try {
      const s = await api(`/api/scan/${id}?since=${since}`);
      since = s.progressTotal;
      for (const item of s.progress) {
        const li = document.createElement('li');
        li.textContent = item.msg;
        $('progressLog').appendChild(li);
        $('progressLog').scrollTop = $('progressLog').scrollHeight;
      }
      $('progressPct').textContent = `${s.percent}%`;
      $('progressBar').style.width = `${s.percent}%`;
      if (s.status === 'error') {
        clearInterval(state.pollTimer);
        $('progressTitle').textContent = 'Scan failed';
        showError(s.error);
      } else if (s.status === 'done') {
        clearInterval(state.pollTimer);
        $('progressTitle').textContent = 'Scan complete';
        renderReport(s.report);
      }
    } catch (err) {
      clearInterval(state.pollTimer);
      showError(err.message);
    }
  }, 350);
}

async function launchScan(payload) {
  clearInterval(state.pollTimer);
  $('reportSection').classList.add('hidden');
  $('progressCard').classList.remove('hidden');
  $('progressTitle').textContent = 'Starting scan…';
  $('progressPct').textContent = '0%';
  $('progressBar').style.width = '0%';
  $('progressLog').innerHTML = '';

  try {
    const { id } = await api('/api/scan', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload),
    });
    pollJob(id);
  } catch (err) {
    $('progressCard').classList.add('hidden');
    showError(err.message);
  }
}

function renderReport(r) {
  state.report = r;
  state.sevFilter = 'all';
  state.hideInfo = true;
  const sec = $('reportSection');
  sec.classList.remove('hidden');

  const statsLine = r.stats
    ? `${r.stats.textScanned} text files scanned (${r.stats.totalFiles} total, ${fmtBytes(r.stats.bytes)}) · ${r.stats.binaries} binaries`
    : `${(r.binaries || []).length} binary/file analyzed`;

  const binsHtml = (r.binaries || []).length ? `
    <div class="card">
      <h3>Installers &amp; Binaries (${r.binaries.length})</h3>
      <div class="bin-grid">
        ${r.binaries.map((b) => `
          <div class="bin-card">
            <h4>${esc(b.name)}</h4>
            <div class="kv">
              <span>Size</span><span>${fmtBytes(b.size)}</span>
              <span>Type</span><span>${esc(b.frameworks?.length ? b.frameworks.join(', ') : b.type)}</span>
              <span>Entropy</span><span>${b.entropy} / 8.0</span>
              <span>SHA-256</span><code>${esc(b.sha256)}</code>
              ${b.signature?.checked ? `<span>Signature</span><span>${esc(b.signature.status)}${b.signature.signerName ? ` — ${esc(b.signature.signerName)}` : ''}</span>` : ''}
              ${b.virusTotal?.checked ? `<span>VirusTotal</span><span>${b.virusTotal.known ? `<a href="${esc(b.virusTotal.link)}" target="_blank" rel="noreferrer">${b.virusTotal.malicious} malicious / ${b.virusTotal.suspicious} suspicious</a>` : 'Unknown file'}</span>` : ''}
            </div>
          </div>
        `).join('')}
      </div>
    </div>` : '';

  const advice = r.advice || (
    r.level === 'danger' ? 'Critical or multiple high-risk threats were detected. Do NOT install or run this software.' :
    r.level === 'warn' ? 'High-risk patterns were found. Do not install unless you reviewed every warning below and trust the author.' :
    r.level === 'review' ? 'Some unusual patterns were found. Check the findings below before deciding whether to install.' :
    'No malicious patterns were detected in this scan.'
  );

  sec.innerHTML = `
    <div class="verdict ${esc(r.level)}">
      <div>
        <h2>${esc(r.verdict)}</h2>
        <p class="verdict-advice">${esc(advice)}</p>
        <div class="small muted">${esc(statsLine)}</div>
      </div>
      <div class="score-pill">Risk ${r.score} / 100</div>
    </div>
    ${binsHtml}
    <div class="card">
      <div class="pills" id="sevPills"></div>
      <div id="findingsList"></div>
    </div>
  `;
  renderFindings();
}

function renderFindings() {
  const r = state.report;
  if (!r) return;
  const sevs = ['critical', 'high', 'medium', 'low', 'info'];
  $('sevPills').innerHTML =
    `<button class="pill ${state.sevFilter === 'all' ? 'active' : ''}" data-sev="all">All (${r.findings.length})</button>` +
    sevs.map((s) => `<button class="pill ${state.sevFilter === s ? 'active' : ''}" data-sev="${s}"><span class="sev ${s}">${s}</span> ${r.summary[s] || 0}</button>`).join('') +
    `<label class="check small" style="margin-left:auto"><input type="checkbox" id="toggleInfo" ${state.hideInfo ? 'checked' : ''}> Hide info</label>`;

  $('sevPills').querySelectorAll('.pill').forEach((p) => {
    p.addEventListener('click', () => { state.sevFilter = p.dataset.sev; renderFindings(); });
  });
  $('toggleInfo').addEventListener('change', (e) => { state.hideInfo = e.target.checked; renderFindings(); });

  const list = r.findings.filter((f) => {
    if (state.sevFilter !== 'all') return f.severity === state.sevFilter;
    return !state.hideInfo || f.severity !== 'info';
  });

  $('findingsList').innerHTML = list.length
    ? list.map((f) => `
      <div class="finding">
        <div class="finding-head">
          <span class="sev ${esc(f.severity)}">${esc(f.severity)}</span>
          <b>${esc(f.title)}</b>
          ${f.file ? `<span class="finding-file">${esc(f.file)}${f.line ? `:${f.line}` : ''}</span>` : ''}
        </div>
        ${f.desc ? `<p class="finding-desc">${esc(f.desc)}</p>` : ''}
        ${f.snippet ? `<pre class="snippet">${esc(f.snippet)}</pre>` : ''}
      </div>
    `).join('')
    : '<p class="muted small">No findings match the current filter.</p>';
}

// Settings dialog
$('btnSettings').addEventListener('click', async () => {
  const s = await api('/api/settings');
  $('setGithub').value = s.githubToken || '';
  $('setVT').value = s.virusTotalKey || '';
  $('setMaxDl').value = s.maxDownloadMb;
  $('setMaxEx').value = s.maxExtractMb;
  $('setKeep').checked = Boolean(s.keepFiles);
  $('settingsDlg').showModal();
});

$('btnSaveSettings').addEventListener('click', async (e) => {
  e.preventDefault();
  await api('/api/settings', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      githubToken: $('setGithub').value,
      virusTotalKey: $('setVT').value,
      maxDownloadMb: Number($('setMaxDl').value),
      maxExtractMb: Number($('setMaxEx').value),
      keepFiles: $('setKeep').checked,
    }),
  });
  $('settingsDlg').close();
});

// History dialog
$('btnHistory').addEventListener('click', async () => {
  const list = await api('/api/reports');
  $('historyList').innerHTML = list.length
    ? list.map((h) => `
      <button class="history-item" data-file="${esc(h.file)}">
        <div>
          <b>${esc(h.label || h.file)}</b>
          <div class="small muted">${new Date(h.finishedAt).toLocaleString()} · ${esc(h.kind)}</div>
        </div>
        <span class="sev ${h.level === 'danger' ? 'critical' : h.level === 'warn' ? 'high' : h.level === 'review' ? 'medium' : 'info'}">${esc(h.score)}/100</span>
      </button>`).join('')
    : '<p class="muted small">No saved reports yet.</p>';
  $('historyList').querySelectorAll('.history-item').forEach((btn) => {
    btn.addEventListener('click', async () => {
      const rep = await api(`/api/reports/${encodeURIComponent(btn.dataset.file)}`);
      $('historyDlg').close();
      renderReport(rep);
    });
  });
  $('historyDlg').showModal();
});

$('btnCloseHistory').addEventListener('click', () => $('historyDlg').close());
