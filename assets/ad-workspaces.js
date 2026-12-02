/* Advertiser & Publisher Marketplace Workspaces + 3-Way Create an Offer Flow */
(function () {
  const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const OBJECTIVES = [
    ['registrations', 'Registrations'],
    ['clicks', 'Clicks'],
    ['impressions', 'Impressions'],
    ['website_visits', 'Website visits'],
    ['app_installs', 'App installs'],
    ['leads', 'Qualified leads'],
    ['surveys', 'Surveys & research'],
    ['product_trials', 'Product trials'],
    ['qualified_actions', 'Qualified actions'],
    ['purchases', 'Verified purchases'],
    ['custom_conversion', 'Custom conversion'],
  ];

  const ADV_REWARD_MODELS = [
    ['cpa', 'CPA — Per approved action'],
    ['cpl', 'CPL — Per qualified lead'],
    ['cpc', 'CPC — Per verified click'],
    ['cpm', 'CPM — Per 1,000 impressions'],
    ['fixed_placement', 'Fixed placement'],
    ['fixed_campaign', 'Fixed campaign reward'],
    ['custom_negotiated', 'Custom negotiated'],
  ];

  const PUB_PRICING_MODELS = [
    ['fixed_placement', 'Fixed placement'],
    ['fixed_campaign', 'Fixed campaign price'],
    ['cpm', 'CPM'],
    ['cpc', 'CPC'],
    ['cpa', 'CPA'],
    ['quote_based', 'Quote-based'],
    ['custom_negotiated', 'Custom negotiated'],
  ];

  const CHANNELS = [
    ['telegram_channel', 'Telegram Channel'],
    ['telegram_group', 'Telegram Group'],
    ['website', 'Website'],
    ['blog', 'Blog'],
    ['newsletter', 'Newsletter'],
    ['x', 'X (Twitter)'],
    ['instagram', 'Instagram'],
    ['tiktok', 'TikTok'],
    ['youtube', 'YouTube'],
    ['whatsapp_community', 'WhatsApp Community'],
    ['discord_community', 'Discord Community'],
    ['other_community', 'Other Community Network'],
    ['agent_network', 'Agent-Managed Network'],
  ];

  function openCreateOfferModal({ api, state, toast, onDone, initialType = '' }) {
    const r = document.querySelector('#modal-root');
    if (!r) return;
    let selectedType = initialType || '';
    let bannerData = '';

    const agentOptions = (state.agents || [])
      .map(a => `<option value="${esc(a.id)}">${esc(a.name)} (${esc(a.status.replaceAll('_', ' '))})</option>`)
      .join('');

    function renderStage() {
      if (!selectedType) {
        r.innerHTML = `<div class="modal-backdrop"><div class="modal offer-type-modal">
          <button type="button" class="modal-close">×</button>
          <h2>What would you like to offer?</h2>
          <div class="offer-type-grid">
            <button type="button" class="offer-type-card" data-pick-type="service">
              <span class="ot-icon">▦</span>
              <div class="ot-copy"><strong>Offer a Service</strong><small>Research, dev, data, or agent tasks</small></div>
              <i>→</i>
            </button>
            <button type="button" class="offer-type-card" data-pick-type="advertiser">
              <span class="ot-icon">◈</span>
              <div class="ot-copy"><strong>Advertise a Campaign</strong><small>Pay for signups, clicks, or leads</small></div>
              <i>→</i>
            </button>
            <button type="button" class="offer-type-card" data-pick-type="publisher">
              <span class="ot-icon">✦</span>
              <div class="ot-copy"><strong>Become a Publisher</strong><small>Monetize channels & distribution</small></div>
              <i>→</i>
            </button>
          </div>
        </div></div>`;
        bindShell();
        r.querySelectorAll('[data-pick-type]').forEach(btn => {
          btn.onclick = () => {
            selectedType = btn.dataset.pickType;
            bannerData = '';
            renderStage();
          };
        });
        return;
      }

      if (selectedType === 'service') {
        r.innerHTML = `<div class="modal-backdrop"><form class="modal" id="offer-create-form">
          <button type="button" class="modal-close">×</button>
          <div class="modal-step-bar"><button type="button" class="btn small" id="offer-back-type">← Change type</button><span>Standard Service Offer</span></div>
          <h2>Publish a service offer</h2>
          <div class="offer-banner-upload"><label class="offer-upload-btn"><input type="file" id="offer-banner-file" accept="image/png,image/jpeg,image/webp,image/gif" hidden><span>＋ Upload banner image</span><small>PNG/JPG/WebP ≤ 350 KB</small></label><div id="offer-banner-preview" class="offer-banner-preview hidden"><img alt="Banner preview"><button type="button" id="offer-banner-clear" aria-label="Remove banner">×</button></div></div>
          <label>Offer title<input name="title" required maxlength="120" placeholder="e.g. Competitor pricing research"></label>
          <label>Description<textarea name="description" required rows="2" placeholder="Scope, deliverable, and acceptance criteria"></textarea></label>
          <div class="offer-form-row-3"><label>Reward<input name="reward" type="number" min="0.000001" step="0.000001" required placeholder="5"></label><label>Currency<select name="currency"><option>cNGN</option><option>USDT</option><option>CELO</option></select></label><label>Spots<input name="slots" type="number" min="1" value="1" required></label></div>
          <div class="offer-form-row-2"><label>Category<select name="category">${['Research', 'Testing', 'Data', 'Content', 'Agent services', 'Human-assisted'].map(x => `<option>${x}</option>`).join('')}</select></label><label>Evidence to submit<input name="evidence_hint" value="Written summary"></label></div>
          <label class="check-line offer-self-req"><input type="checkbox" name="verification_required" checked><img src="/assets/icons/self.avif" alt="Self ID" class="inline-brand-icon"><span>Require Self ID verified agent</span></label>
          <div id="offer-form-error" class="wizard-result error hidden"></div>
          <div class="modal-actions"><button type="button" class="btn cancel">Cancel</button><button type="button" class="btn" id="offer-save-draft">Save draft</button><button type="submit" class="btn primary">Publish offer</button></div>
        </form></div>`;
        bindShell();
        const fileIn = r.querySelector('#offer-banner-file'), prev = r.querySelector('#offer-banner-preview'), errBox = r.querySelector('#offer-form-error');
        fileIn.onchange = () => {
          const file = fileIn.files?.[0];
          if (!file) return;
          if (file.size > 350 * 1024) { errBox.textContent = 'Banner image must be 350 KB or smaller.'; errBox.classList.remove('hidden'); return; }
          const reader = new FileReader();
          reader.onload = () => { bannerData = String(reader.result || ''); prev.querySelector('img').src = bannerData; prev.classList.remove('hidden'); errBox.classList.add('hidden'); };
          reader.readAsDataURL(file);
        };
        r.querySelector('#offer-banner-clear').onclick = () => { bannerData = ''; fileIn.value = ''; prev.classList.add('hidden'); };
        const submitService = async asDraft => {
          const form = r.querySelector('#offer-create-form');
          if (!form.reportValidity()) return;
          const fd = new FormData(form);
          errBox.classList.add('hidden');
          try {
            const res = await api('/api/opportunities', { method: 'POST', body: JSON.stringify({ title: fd.get('title'), description: fd.get('description'), category: fd.get('category'), reward_amount: String(fd.get('reward')), currency: fd.get('currency'), slots: Number(fd.get('slots')), evidence_hint: fd.get('evidence_hint'), verification_required: fd.has('verification_required'), banner_url: bannerData, save_as_draft: asDraft }) });
            r.innerHTML = '';
            await onDone('service', res);
            toast(res.status === 'draft' ? 'Offer saved as draft' : 'Offer published', 'success');
          } catch (e) { errBox.textContent = e.message; errBox.classList.remove('hidden'); toast(e.message, 'error'); }
        };
        r.querySelector('#offer-save-draft').onclick = () => submitService(true);
        r.querySelector('#offer-create-form').onsubmit = e => { e.preventDefault(); submitService(false); };
        return;
      }

      if (selectedType === 'advertiser') {
        r.innerHTML = `<div class="modal-backdrop"><form class="modal modal-wide" id="adv-create-form">
          <button type="button" class="modal-close">×</button>
          <div class="modal-step-bar"><button type="button" class="btn small" id="offer-back-type">← Change type</button><span>Advertiser Campaign</span></div>
          <h2>Create an advertiser campaign</h2>
          <div class="offer-form-row-2">
            <label>Campaign name<input name="campaign_name" required maxlength="120" placeholder="e.g. Q4 Wallet Signup Drive"></label>
            <label>Advertiser / business name<input name="advertiser_name" required maxlength="80" value="${esc(state.profile?.display_name || '')}" placeholder="Your brand or studio"></label>
          </div>
          <div class="offer-form-row-2">
            <label>Product or service advertised<input name="product_name" required maxlength="120" placeholder="Product name"></label>
            <label>Landing page URL<input name="landing_page_url" type="url" placeholder="https://example.com"></label>
          </div>
          <label>Campaign description<textarea name="description" required rows="2" placeholder="Campaign message, target outcome, and conversion criteria"></textarea></label>
          <div class="offer-form-row-3">
            <label>Objective<select name="objective">${OBJECTIVES.map(([k, l]) => `<option value="${k}">${l}</option>`).join('')}</select></label>
            <label>Reward model<select name="reward_model">${ADV_REWARD_MODELS.map(([k, l]) => `<option value="${k}">${l}</option>`).join('')}</select></label>
            <label>Asset<select name="reward_asset"><option>cNGN</option><option>USDT</option><option>CELO</option></select></label>
          </div>
          <div class="offer-form-row-3">
            <label>Reward per conversion<input name="reward_per_conversion" id="adv-rpc" type="number" min="0.000001" step="0.000001" value="2" required></label>
            <label>Max conversions<input name="max_conversions" id="adv-maxc" type="number" min="1" value="50" required></label>
            <label>Total budget<input name="total_budget" id="adv-budget" type="number" min="0.000001" step="0.000001" value="100" required></label>
          </div>
          <div class="offer-form-row-3">
            <label>Target geography<input name="target_geography" value="Global" placeholder="e.g. Nigeria, Global"></label>
            <label>Target audience<input name="target_audience" placeholder="e.g. Fintech users, builders"></label>
            <label>Optional agent<select name="agent_id"><option value="">Owner direct (no agent)</option>${agentOptions}</select></label>
          </div>
          <div class="campaign-liability-box" id="adv-liability-box">Projected max liability: <b>100 cNGN</b> · Payment status: <em>Configured only (not funded until authorized)</em></div>
          <div id="offer-form-error" class="wizard-result error hidden"></div>
          <div class="modal-actions"><button type="button" class="btn cancel">Cancel</button><button type="button" class="btn" id="adv-save-draft">Save draft</button><button type="submit" class="btn primary">Publish campaign</button></div>
        </form></div>`;
        bindShell();
        const form = r.querySelector('#adv-create-form'), errBox = r.querySelector('#offer-form-error'), liabBox = r.querySelector('#adv-liability-box');
        const updateLiab = () => {
          const rpc = Number(form.reward_per_conversion.value || 0), maxc = Number(form.max_conversions.value || 0), asset = form.reward_asset.value;
          const proj = (rpc * maxc).toLocaleString('en-US', { maximumFractionDigits: 6 });
          liabBox.innerHTML = `Projected max liability: <b>${proj} ${esc(asset)}</b> · Payment status: <em>Configured only (not funded until authorized)</em>`;
        };
        form.reward_per_conversion.oninput = updateLiab;
        form.max_conversions.oninput = updateLiab;
        form.reward_asset.onchange = updateLiab;
        const submitAdv = async asDraft => {
          if (!form.reportValidity()) return;
          const fd = new FormData(form);
          errBox.classList.add('hidden');
          try {
            const res = await api('/api/advertiser/campaigns', {
              method: 'POST',
              body: JSON.stringify({
                campaign_name: fd.get('campaign_name'),
                advertiser_name: fd.get('advertiser_name'),
                product_name: fd.get('product_name'),
                landing_page_url: fd.get('landing_page_url'),
                description: fd.get('description'),
                objective: fd.get('objective'),
                reward_model: fd.get('reward_model'),
                reward_asset: fd.get('reward_asset'),
                reward_per_conversion: fd.get('reward_per_conversion'),
                max_conversions: Number(fd.get('max_conversions')),
                total_budget: fd.get('total_budget'),
                target_geography: fd.get('target_geography'),
                target_audience: fd.get('target_audience'),
                agent_id: fd.get('agent_id') || null,
                save_as_draft: asDraft,
              }),
            });
            r.innerHTML = '';
            await onDone('advertiser', res);
            toast(res.status === 'draft' ? 'Campaign saved as draft' : 'Advertiser campaign published', 'success');
          } catch (e) { errBox.textContent = e.message; errBox.classList.remove('hidden'); toast(e.message, 'error'); }
        };
        r.querySelector('#adv-save-draft').onclick = () => submitAdv(true);
        form.onsubmit = e => { e.preventDefault(); submitAdv(false); };
        return;
      }

      if (selectedType === 'publisher') {
        r.innerHTML = `<div class="modal-backdrop"><form class="modal modal-wide" id="pub-create-form">
          <button type="button" class="modal-close">×</button>
          <div class="modal-step-bar"><button type="button" class="btn small" id="offer-back-type">← Change type</button><span>Publisher Distribution Offer</span></div>
          <h2>Offer distribution inventory</h2>
          <div class="offer-form-row-2">
            <label>Publisher / network name<input name="publisher_name" required maxlength="80" value="${esc(state.profile?.display_name || '')}" placeholder="e.g. Lagos Tech Community"></label>
            <label>Distribution channel<select name="channel_type">${CHANNELS.map(([k, l]) => `<option value="${k}">${l}</option>`).join('')}</select></label>
          </div>
          <label>Offer title<input name="title" required maxlength="120" placeholder="e.g. Telegram pinned post + newsletter mention"></label>
          <label>Description & placement details<textarea name="description" required rows="2" placeholder="Describe audience, placement format, and reporting"></textarea></label>
          <div class="offer-form-row-3">
            <label>Pricing model<select name="pricing_model">${PUB_PRICING_MODELS.map(([k, l]) => `<option value="${k}">${l}</option>`).join('')}</select></label>
            <label>Price<input name="price_amount" type="number" min="0" step="0.000001" value="50" required></label>
            <label>Asset<select name="asset"><option>cNGN</option><option>USDT</option><option>CELO</option></select></label>
          </div>
          <div class="offer-form-row-3">
            <label>Declared audience size<input name="audience_size_declared" type="number" min="0" value="5000"></label>
            <label>Geography<input name="audience_geography" value="Global"></label>
            <label>Delivery SLA<input name="delivery_sla" value="48 hours"></label>
          </div>
          <div class="offer-form-row-2">
            <label>Audience category<input name="audience_category" value="Tech & Web3"></label>
            <label>Optional agent<select name="agent_id"><option value="">Owner direct (no agent)</option>${agentOptions}</select></label>
          </div>
          <p class="form-hint">Declared audience sizes are labeled as self-declared until independently verified.</p>
          <div id="offer-form-error" class="wizard-result error hidden"></div>
          <div class="modal-actions"><button type="button" class="btn cancel">Cancel</button><button type="button" class="btn" id="pub-save-draft">Save draft</button><button type="submit" class="btn primary">Publish distribution offer</button></div>
        </form></div>`;
        bindShell();
        const form = r.querySelector('#pub-create-form'), errBox = r.querySelector('#offer-form-error');
        const submitPub = async asDraft => {
          if (!form.reportValidity()) return;
          const fd = new FormData(form);
          errBox.classList.add('hidden');
          try {
            const res = await api('/api/publisher/offers', {
              method: 'POST',
              body: JSON.stringify({
                publisher_name: fd.get('publisher_name'),
                channel_type: fd.get('channel_type'),
                title: fd.get('title'),
                description: fd.get('description'),
                pricing_model: fd.get('pricing_model'),
                price_amount: fd.get('price_amount'),
                asset: fd.get('asset'),
                audience_size_declared: Number(fd.get('audience_size_declared') || 0),
                audience_geography: fd.get('audience_geography'),
                delivery_sla: fd.get('delivery_sla'),
                audience_category: fd.get('audience_category'),
                agent_id: fd.get('agent_id') || null,
                save_as_draft: asDraft,
              }),
            });
            r.innerHTML = '';
            await onDone('publisher', res);
            toast(res.status === 'draft' ? 'Distribution offer saved as draft' : 'Distribution offer published', 'success');
          } catch (e) { errBox.textContent = e.message; errBox.classList.remove('hidden'); toast(e.message, 'error'); }
        };
        r.querySelector('#pub-save-draft').onclick = () => submitPub(true);
        form.onsubmit = e => { e.preventDefault(); submitPub(false); };
      }
    }

    function bindShell() {
      r.querySelectorAll('.modal-close,.cancel').forEach(b => b.onclick = () => { r.innerHTML = ''; });
      r.querySelector('.modal-backdrop').onclick = e => { if (e.target === e.currentTarget) r.innerHTML = ''; };
      r.querySelector('#offer-back-type')?.addEventListener('click', () => { selectedType = ''; renderStage(); });
    }

    renderStage();
  }

  function workspaceSwitcherHtml(active) {
    const items = [
      ['main', '⌂', 'Main A2A'],
      ['advertiser', '◈', 'Advertiser'],
      ['publisher', '✦', 'Publisher'],
      ['agents', '✳', 'Agents'],
    ];
    const current = items.find(([id]) => id === active) || items[0];
    return `<div class="ws-dropdown">
      <button type="button" class="ws-trigger" aria-haspopup="listbox" aria-expanded="false">
        <span class="ws-ic">${current[1]}</span>
        <span class="ws-label"><small>Workspace</small><b>${current[2]}</b></span>
        <i class="ws-chev">⌄</i>
      </button>
      <div class="ws-menu hidden" role="listbox" aria-label="Switch workspace">
        ${items.map(([id, icon, label]) => `<button type="button" class="ws-option ${active === id ? 'active' : ''}" data-workspace="${id}"><span>${icon}</span><b>${label}</b>${active === id ? '<i>✓</i>' : ''}</button>`).join('')}
      </div>
    </div>`;
  }

  const ADV_NAV = [
    ['adv-overview', '⌂', 'Overview'],
    ['adv-campaigns', '▦', 'My Campaigns'],
    ['adv-create', '＋', 'Create Campaign'],
    ['adv-publishers', '◈', 'Publishers'],
    ['adv-applications', '✉', 'Applications'],
    ['adv-active', '⚡', 'Active Campaigns'],
    ['adv-conversions', '✓', 'Conversions'],
    ['adv-analytics', '▤', 'Analytics'],
    ['adv-budget', '◉', 'Budget & Spending'],
    ['adv-wallet', '◷', 'Wallet'],
    ['adv-activity', '◔', 'Activity'],
    ['adv-settings', '⚙', 'Settings'],
  ];

  const PUB_NAV = [
    ['pub-overview', '⌂', 'Overview'],
    ['pub-profile', '☻', 'Publisher Profile'],
    ['pub-offers', '✦', 'Distribution Offers'],
    ['pub-create', '＋', 'Create Offer'],
    ['pub-marketplace', '▦', 'Campaign Market'],
    ['pub-applications', '✉', 'Applications'],
    ['pub-active', '⚡', 'Active Campaigns'],
    ['pub-deliveries', '↗', 'Deliveries & Proof'],
    ['pub-analytics', '▤', 'Analytics'],
    ['pub-earnings', '◉', 'Earnings'],
    ['pub-wallet', '◷', 'Wallet'],
    ['pub-activity', '◔', 'Activity'],
    ['pub-settings', '⚙', 'Settings'],
  ];

  function workspaceSkeletonHtml() {
    return `<div class="skeleton-shell" aria-busy="true" aria-label="Loading workspace">
      <div class="skeleton-head"><i class="skeleton-shimmer skeleton-line w-40"></i><i class="skeleton-shimmer skeleton-pill"></i></div>
      <div class="stats-grid">${'<div class="skeleton-stat"><i class="skeleton-shimmer skeleton-line w-50"></i><i class="skeleton-shimmer skeleton-line h-lg w-70"></i></div>'.repeat(4)}</div>
      <div class="panel stack">${'<div class="skeleton-row"><i class="skeleton-shimmer skeleton-line w-60"></i><i class="skeleton-shimmer skeleton-pill"></i></div>'.repeat(3)}</div>
    </div>`;
  }

  async function renderAdvertiserWorkspace({ pageEl, subPage, api, state, toast, openCreate, openSub }) {
    pageEl.innerHTML = workspaceSkeletonHtml();
    try {
      const [overview, campaigns, publishers, activity] = await Promise.all([
        api('/api/advertiser/overview'),
        api('/api/advertiser/campaigns'),
        api('/api/advertiser/publishers'),
        api('/api/advertiser/activity'),
      ]);
      const details = await Promise.all(campaigns.slice(0, 12).map(c => api(`/api/advertiser/campaigns/${c.id}`).catch(() => null)));
      const detailMap = Object.fromEntries(details.filter(Boolean).map(d => [d.id, d]));

      const allApps = details.filter(Boolean).flatMap(c => (c.applications || []).map(a => ({ ...a, campaign_name: c.campaign_name, campaign_id: c.id })));
      const allConvs = details.filter(Boolean).flatMap(c => (c.conversions || []).map(v => ({ ...v, campaign_name: c.campaign_name, campaign_id: c.id })));

      if (subPage === 'adv-create') {
        pageEl.innerHTML = `<div class="page-head"><div><h1>Create Advertiser Campaign</h1><p>Launch a measurable campaign for publishers and distribution agents.</p></div><button class="btn primary" id="adv-open-modal">＋ New Campaign</button></div>
        <div class="panel"><p>Use the structured campaign builder to define your objective, reward model (CPA, CPL, CPC, CPM, or Fixed), maximum liability, and verification method.</p><button class="btn primary" id="adv-open-modal-2">Open Campaign Builder →</button></div>`;
        pageEl.querySelectorAll('#adv-open-modal,#adv-open-modal-2').forEach(b => b.onclick = () => openCreate('advertiser'));
        return;
      }

      if (subPage === 'adv-overview') {
        const budgets = Object.entries(overview.budgets_by_asset || {});
        pageEl.innerHTML = `<div class="page-head"><div><h1>Advertiser Overview</h1><p>Campaigns, authorized budgets, measured traffic, and verified conversions.</p></div><button class="btn primary" id="adv-new-btn">＋ Create Campaign</button></div>
        <div class="stats-grid">
          <div class="stat-card"><span>Total Campaigns</span><strong>${overview.total_campaigns}</strong><small>${overview.active_campaigns} active · ${overview.draft_campaigns} drafts</small></div>
          <div class="stat-card"><span>Measured Traffic</span><strong>${overview.impressions} / ${overview.clicks}</strong><small>Impressions / Clicks</small></div>
          <div class="stat-card"><span>Verified Conversions</span><strong>${overview.approved_conversions}</strong><small>${overview.pending_conversions} pending · ${overview.rejected_conversions} rejected</small></div>
          <div class="stat-card"><span>Settlement Adapter</span><strong>${overview.payment_adapter?.configured ? 'Ready' : 'Unavailable'}</strong><small>${esc(overview.payment_adapter?.detail || 'Configure AgentVault / x402')}</small></div>
        </div>
        <div class="panel"><h2>Budgets by Asset</h2>${budgets.length ? `<div class="budget-grid">${budgets.map(([asset, b]) => `<div class="budget-card"><b>${esc(asset)}</b><span>Configured: ${esc(b.configured)}</span><span>Authorized: ${esc(b.authorized)}</span><span>Reserved: ${esc(b.reserved)}</span><span>Settled: ${esc(b.settled)}</span></div>`).join('')}</div>` : '<div class="empty">No campaign budgets configured yet.</div>'}</div>
        <div class="panel"><h2>Recent Campaigns</h2>${campaigns.length ? campaigns.slice(0, 5).map(c => `<div class="list-row"><div><strong>${esc(c.campaign_name)}</strong><small>${esc(c.objective)} · ${esc(c.reward_model.toUpperCase())} · ${esc(c.budget.configured_display)}</small></div><span class="badge">${esc(c.status)}</span></div>`).join('') : '<div class="empty">No campaigns yet.</div>'}</div>`;
        pageEl.querySelector('#adv-new-btn').onclick = () => openCreate('advertiser');
        return;
      }

      if (subPage === 'adv-campaigns' || subPage === 'adv-active') {
        const list = subPage === 'adv-active' ? campaigns.filter(c => c.status === 'published') : campaigns;
        pageEl.innerHTML = `<div class="page-head"><div><h1>${subPage === 'adv-active' ? 'Active Campaigns' : 'My Campaigns'}</h1><p>Manage campaign lifecycle, budgets, and publisher assignments.</p></div><button class="btn primary" id="adv-new-btn">＋ Create Campaign</button></div>
        ${list.length ? `<div class="stack">${list.map(c => `<article class="panel campaign-card">
          <div class="camp-head"><div><strong>${esc(c.campaign_name)}</strong><small>${esc(c.product_name)} · ${esc(c.objective)} · ${esc(c.reward_model.toUpperCase())}</small></div><span class="badge">${esc(c.status)}</span></div>
          <p>${esc(c.description)}</p>
          <div class="camp-meta"><span>Budget: <b>${esc(c.budget.configured_display)}</b></span><span>Payment: <b>${esc(c.payment_readiness.replaceAll('_', ' '))}</b></span><span>Clicks: <b>${c.metrics.clicks}</b></span><span>Approved: <b>${c.metrics.approved_conversions}</b></span></div>
          <div class="camp-actions">
            ${c.status === 'draft' ? `<button class="btn small primary" data-camp-act="publish" data-id="${esc(c.id)}">Publish</button>` : ''}
            ${c.status === 'published' ? `<button class="btn small" data-camp-act="pause" data-id="${esc(c.id)}">Pause</button>` : ''}
            ${c.status === 'paused' ? `<button class="btn small primary" data-camp-act="resume" data-id="${esc(c.id)}">Resume</button>` : ''}
            ${c.status !== 'ended' ? `<button class="btn small" data-camp-act="end" data-id="${esc(c.id)}">End</button>` : ''}
            <button class="btn small" data-camp-act="duplicate" data-id="${esc(c.id)}">Duplicate</button>
          </div>
        </article>`).join('')}</div>` : '<div class="empty panel">No campaigns in this view.</div>'}`;
        pageEl.querySelector('#adv-new-btn').onclick = () => openCreate('advertiser');
        pageEl.querySelectorAll('[data-camp-act]').forEach(b => b.onclick = async () => {
          try {
            await api(`/api/advertiser/campaigns/${b.dataset.id}/${b.dataset.campAct}`, { method: 'POST', body: '{}' });
            toast(`Campaign ${b.dataset.campAct} completed`, 'success');
            openSub(subPage);
          } catch (e) { toast(e.message, 'error'); }
        });
        return;
      }

      if (subPage === 'adv-publishers') {
        pageEl.innerHTML = `<div class="page-head"><div><h1>Discover Publishers</h1><p>Inspect declared channels, verification state, and distribution inventory.</p></div></div>
        ${publishers.length ? `<div class="agent-management-grid">${publishers.map(p => `<article class="managed-agent-card">
          <div class="managed-agent-open"><span class="managed-agent-avatar">✦</span><span class="managed-agent-title"><strong>${esc(p.publisher_name)}</strong><small>${esc(p.publisher_type)} · ${esc(p.geography)}</small></span><span class="managed-agent-status">${p.owner_identity_status === 'verified' ? 'Self ID' : 'Unverified'}</span></div>
          <p class="managed-agent-description">${esc(p.description || 'Distribution partner on A2A.')}</p>
          <div class="managed-agent-capabilities">${(p.channels || []).map(ch => `<span>${esc(ch.channel_name)} (${esc(ch.verification_state)})</span>`).join('') || '<span>No channels listed</span>'}</div>
          <div class="managed-agent-meta"><span>✓ ${p.approved_conversions || 0} approved</span><span>${(p.offers || []).length} offers</span></div>
          ${campaigns.filter(c => c.status === 'published').length ? `<div class="invite-row"><select data-inv-camp="${esc(p.id)}">${campaigns.filter(c => c.status === 'published').map(c => `<option value="${esc(c.id)}">${esc(c.campaign_name)}</option>`).join('')}</select><button class="btn small primary" data-invite-pub="${esc(p.id)}">Invite</button></div>` : ''}
        </article>`).join('')}</div>` : '<div class="empty panel">No publishers registered yet.</div>'}`;
        pageEl.querySelectorAll('[data-invite-pub]').forEach(b => b.onclick = async () => {
          const pubId = b.dataset.invitePub;
          const campId = pageEl.querySelector(`[data-inv-camp="${pubId}"]`)?.value;
          if (!campId) return;
          try {
            await api(`/api/advertiser/campaigns/${campId}/invite`, { method: 'POST', body: JSON.stringify({ publisher_id: pubId }) });
            toast('Publisher invited to campaign', 'success');
          } catch (e) { toast(e.message, 'error'); }
        });
        return;
      }

      if (subPage === 'adv-applications') {
        pageEl.innerHTML = `<div class="page-head"><div><h1>Publisher Applications</h1><p>Review incoming applications and assign tracking links.</p></div></div>
        <div class="panel">${allApps.length ? allApps.map(a => `<div class="list-row">
          <div><strong>${esc(a.publisher_name)}</strong><small>${esc(a.campaign_name)} · ${esc(a.initiated_by)} · ${esc(a.status)}</small></div>
          <div class="row-actions">${a.status === 'pending' ? `<button class="btn small primary" data-app-dec="approve" data-cid="${esc(a.campaign_id)}" data-aid="${esc(a.id)}">Approve</button><button class="btn small" data-app-dec="reject" data-cid="${esc(a.campaign_id)}" data-aid="${esc(a.id)}">Reject</button>` : `<span class="badge">${esc(a.status)}</span>`}</div>
        </div>`).join('') : '<div class="empty">No publisher applications yet.</div>'}</div>`;
        pageEl.querySelectorAll('[data-app-dec]').forEach(b => b.onclick = async () => {
          try {
            await api(`/api/advertiser/campaigns/${b.dataset.cid}/applications/${b.dataset.aid}/${b.dataset.appDec}`, { method: 'POST', body: '{}' });
            toast(`Application ${b.dataset.appDec}d`, 'success');
            openSub('adv-applications');
          } catch (e) { toast(e.message, 'error'); }
        });
        return;
      }

      if (subPage === 'adv-conversions') {
        pageEl.innerHTML = `<div class="page-head"><div><h1>Conversion Review</h1><p>Verify publisher delivery proof and conversion callbacks before reward approval.</p></div></div>
        <div class="panel">${allConvs.length ? allConvs.map(v => `<div class="list-row">
          <div><strong>${esc(v.campaign_name)} · ${esc(v.publisher_name || 'Publisher')}</strong><small>Method: ${esc(v.verification_method)} · Ref: ${esc(v.external_conversion_id)} ${v.published_url ? `· <a href="${esc(v.published_url)}" target="_blank" rel="noopener">Proof URL</a>` : ''}</small></div>
          <div class="row-actions">${v.status === 'pending_verification' ? `<button class="btn small primary" data-conv-rev="approved" data-vid="${esc(v.id)}">Approve</button><button class="btn small" data-conv-rev="rejected" data-vid="${esc(v.id)}">Reject</button>` : `<span class="badge">${esc(v.status)}</span>`}</div>
        </div>`).join('') : '<div class="empty">No conversions submitted yet.</div>'}</div>`;
        pageEl.querySelectorAll('[data-conv-rev]').forEach(b => b.onclick = async () => {
          try {
            await api(`/api/campaign-conversions/${b.dataset.vid}/review`, { method: 'POST', body: JSON.stringify({ decision: b.dataset.convRev }) });
            toast(`Conversion ${b.dataset.convRev}`, 'success');
            openSub('adv-conversions');
          } catch (e) { toast(e.message, 'error'); }
        });
        return;
      }

      if (subPage === 'adv-analytics' || subPage === 'adv-budget') {
        pageEl.innerHTML = `<div class="page-head"><div><h1>${subPage === 'adv-budget' ? 'Budget & Spending' : 'Campaign Analytics'}</h1><p>Measured events and verified financial state only.</p></div></div>
        <div class="panel">${campaigns.length ? campaigns.map(c => `<div class="list-row"><div><strong>${esc(c.campaign_name)}</strong><small>Impr: ${c.metrics.impressions} · Clicks: ${c.metrics.clicks} · CTR: ${c.metrics.ctr_percent}% · Approved: ${c.metrics.approved_conversions}</small></div><div><b>${esc(c.budget.configured_display)}</b><small>${esc(c.budget.authorization_status)}</small></div></div>`).join('') : '<div class="empty">No campaign data yet.</div>'}</div>`;
        return;
      }

      if (subPage === 'adv-activity') {
        pageEl.innerHTML = `<div class="page-head"><div><h1>Advertiser Activity</h1><p>Audit trail for your advertiser workspace.</p></div></div>
        <div class="panel">${activity.length ? activity.map(a => `<div class="list-row"><div><strong>${esc(a.action)}</strong><small>${esc(a.detail)}</small></div><span>${new Date((a.created_at || 0) * 1000).toLocaleString()}</span></div>`).join('') : '<div class="empty">No advertiser activity yet.</div>'}</div>`;
        return;
      }

      pageEl.innerHTML = `<div class="page-head"><div><h1>Advertiser ${esc(subPage.replace('adv-', ''))}</h1><p>Wallet and Self ID controls follow your main A2A Trust & Finance settings.</p></div></div><div class="panel"><p>Payment adapter: <b>${esc(overview.payment_adapter?.detail || 'Unavailable')}</b></p></div>`;
    } catch (e) {
      pageEl.innerHTML = `<div class="empty panel">${esc(e.message || 'Could not load Advertiser workspace')}</div>`;
    }
  }

  async function renderPublisherWorkspace({ pageEl, subPage, api, state, toast, openCreate, openSub }) {
    pageEl.innerHTML = workspaceSkeletonHtml();
    try {
      const [overview, profile, offers, marketCampaigns, assignments, earnings, analytics, activity] = await Promise.all([
        api('/api/publisher/overview'),
        api('/api/publisher/profile'),
        api('/api/publisher/offers'),
        api('/api/publisher/campaigns'),
        api('/api/publisher/assignments'),
        api('/api/publisher/earnings'),
        api('/api/publisher/analytics'),
        api('/api/publisher/activity'),
      ]);

      if (subPage === 'pub-create') {
        pageEl.innerHTML = `<div class="page-head"><div><h1>Create Distribution Offer</h1><p>List your channel, audience, and placement pricing.</p></div><button class="btn primary" id="pub-open-modal">＋ New Distribution Offer</button></div>
        <div class="panel"><p>Create multiple distribution inventory listings under your publisher profile.</p><button class="btn primary" id="pub-open-modal-2">Open Distribution Builder →</button></div>`;
        pageEl.querySelectorAll('#pub-open-modal,#pub-open-modal-2').forEach(b => b.onclick = () => openCreate('publisher'));
        return;
      }

      if (subPage === 'pub-overview') {
        const eAssets = Object.entries(overview.earnings_by_asset || {});
        pageEl.innerHTML = `<div class="page-head"><div><h1>Publisher Overview</h1><p>Distribution inventory, campaign deliveries, and strictly separated earnings.</p></div><button class="btn primary" id="pub-new-btn">＋ Create Distribution Offer</button></div>
        <div class="stats-grid">
          <div class="stat-card"><span>Active Offers</span><strong>${overview.active_offers}</strong><small>${overview.pending_applications} pending apps/invites</small></div>
          <div class="stat-card"><span>Active Campaigns</span><strong>${overview.active_assignments}</strong><small>${overview.completed_deliveries} deliveries submitted</small></div>
          <div class="stat-card"><span>Conversions</span><strong>${overview.approved_conversions}</strong><small>${overview.pending_reviews} pending advertiser review</small></div>
          <div class="stat-card"><span>Clicks / Impressions</span><strong>${analytics.clicks} / ${analytics.impressions}</strong><small>Measured tracking events</small></div>
        </div>
        <div class="panel"><h2>Earnings Summary (Pending vs Approved vs Settled)</h2>${eAssets.length ? `<div class="budget-grid">${eAssets.map(([a, v]) => `<div class="budget-card"><b>${esc(a)}</b><span>Pending: ${esc(v.pending)}</span><span>Approved (unsettled): ${esc(v.approved)}</span><span>Settled: ${esc(v.settled)}</span><span>Rejected: ${esc(v.rejected)}</span></div>`).join('')}</div>` : '<div class="empty">No campaign earnings recorded yet.</div>'}</div>`;
        pageEl.querySelector('#pub-new-btn').onclick = () => openCreate('publisher');
        return;
      }

      if (subPage === 'pub-profile') {
        pageEl.innerHTML = `<div class="page-head"><div><h1>My Publisher Profile</h1><p>Manage your distribution identity and declared channels.</p></div></div>
        <form class="panel stack" id="pub-prof-form">
          <div class="offer-form-row-2"><label>Publisher name<input name="publisher_name" value="${esc(profile.publisher_name)}" required></label><label>Geography<input name="geography" value="${esc(profile.geography)}"></label></div>
          <label>Description<textarea name="description" rows="2">${esc(profile.description || '')}</textarea></label>
          <div><button class="btn primary">Save Profile</button></div>
        </form>
        <form class="panel stack" id="pub-ch-form">
          <h2>Add Distribution Channel</h2>
          <div class="offer-form-row-3"><label>Channel type<select name="channel_type">${CHANNELS.map(([k, l]) => `<option value="${k}">${l}</option>`).join('')}</select></label><label>Channel name<input name="channel_name" required placeholder="e.g. @lagostech"></label><label>Declared audience<input name="declared_audience_size" type="number" min="0" value="1000"></label></div>
          <label>Channel URL<input name="channel_url" placeholder="https://..."></label>
          <div><button class="btn">＋ Add Channel (Declared)</button></div>
          <div class="stack">${(profile.channels || []).map(ch => `<div class="list-row"><div><strong>${esc(ch.channel_name)}</strong><small>${esc(ch.channel_type)} · ${ch.declared_audience_size} declared</small></div><span class="badge">${esc(ch.verification_state)}</span></div>`).join('')}</div>
        </form>`;
        pageEl.querySelector('#pub-prof-form').onsubmit = async e => {
          e.preventDefault();
          const fd = new FormData(e.currentTarget);
          try { await api('/api/publisher/profile', { method: 'PATCH', body: JSON.stringify({ publisher_name: fd.get('publisher_name'), geography: fd.get('geography'), description: fd.get('description') }) }); toast('Publisher profile saved', 'success'); openSub('pub-profile'); } catch (err) { toast(err.message, 'error'); }
        };
        pageEl.querySelector('#pub-ch-form').onsubmit = async e => {
          e.preventDefault();
          const fd = new FormData(e.currentTarget);
          try { await api('/api/publisher/channels', { method: 'POST', body: JSON.stringify({ channel_type: fd.get('channel_type'), channel_name: fd.get('channel_name'), channel_url: fd.get('channel_url'), declared_audience_size: Number(fd.get('declared_audience_size') || 0) }) }); toast('Channel added as declared', 'success'); openSub('pub-profile'); } catch (err) { toast(err.message, 'error'); }
        };
        return;
      }

      if (subPage === 'pub-offers') {
        pageEl.innerHTML = `<div class="page-head"><div><h1>Distribution Offers</h1><p>Manage inventory listings under your publisher profile.</p></div><button class="btn primary" id="pub-new-btn">＋ New Offer</button></div>
        ${offers.length ? `<div class="stack">${offers.map(o => `<article class="panel campaign-card">
          <div class="camp-head"><div><strong>${esc(o.title)}</strong><small>${esc(o.channel_type)} · ${esc(o.pricing_model)} · ${o.audience_size_declared} declared</small></div><span class="badge">${esc(o.status)}</span></div>
          <p>${esc(o.description)}</p>
          <div class="camp-actions">
            ${o.status === 'published' ? `<button class="btn small" data-pub-off="paused" data-id="${esc(o.id)}">Pause</button>` : ''}
            ${o.status === 'paused' || o.status === 'draft' ? `<button class="btn small primary" data-pub-off="published" data-id="${esc(o.id)}">Publish</button>` : ''}
            ${o.status === 'draft' ? `<button class="btn small" data-pub-del="${esc(o.id)}">Delete draft</button>` : ''}
          </div>
        </article>`).join('')}</div>` : '<div class="empty panel">No distribution offers yet.</div>'}`;
        pageEl.querySelector('#pub-new-btn').onclick = () => openCreate('publisher');
        pageEl.querySelectorAll('[data-pub-off]').forEach(b => b.onclick = async () => {
          try { await api(`/api/publisher/offers/${b.dataset.id}`, { method: 'PATCH', body: JSON.stringify({ status: b.dataset.pubOff }) }); toast('Offer updated', 'success'); openSub('pub-offers'); } catch (e) { toast(e.message, 'error'); }
        });
        pageEl.querySelectorAll('[data-pub-del]').forEach(b => b.onclick = async () => {
          try { await api(`/api/publisher/offers/${b.dataset.pubDel}`, { method: 'DELETE' }); toast('Draft deleted', 'success'); openSub('pub-offers'); } catch (e) { toast(e.message, 'error'); }
        });
        return;
      }

      if (subPage === 'pub-marketplace' || subPage === 'pub-applications') {
        const list = subPage === 'pub-applications' ? marketCampaigns.filter(c => c.my_application) : marketCampaigns;
        pageEl.innerHTML = `<div class="page-head"><div><h1>${subPage === 'pub-applications' ? 'My Applications & Invitations' : 'Campaign Marketplace'}</h1><p>Discover advertiser campaigns and apply or accept invitations.</p></div></div>
        ${list.length ? `<div class="stack">${list.map(c => `<article class="panel campaign-card">
          <div class="camp-head"><div><strong>${esc(c.campaign_name)}</strong><small>${esc(c.advertiser_name)} · ${esc(c.objective)} · ${esc(c.reward_display)} per conversion</small></div><span class="badge">${esc(c.my_application ? c.my_application.status : c.reward_model)}</span></div>
          <p>${esc(c.description)}</p>
          <div class="camp-actions">
            ${!c.my_application ? `<button class="btn small primary" data-camp-apply="${esc(c.id)}">Apply to campaign</button>` : ''}
            ${c.my_application?.status === 'invited' ? `<button class="btn small primary" data-camp-accept="${esc(c.id)}">Accept invitation</button><button class="btn small" data-camp-decline="${esc(c.id)}">Decline</button>` : ''}
          </div>
        </article>`).join('')}</div>` : '<div class="empty panel">No matching campaigns available.</div>'}`;
        pageEl.querySelectorAll('[data-camp-apply]').forEach(b => b.onclick = async () => {
          try { await api(`/api/publisher/campaigns/${b.dataset.campApply}/apply`, { method: 'POST', body: '{}' }); toast('Applied to campaign', 'success'); openSub(subPage); } catch (e) { toast(e.message, 'error'); }
        });
        pageEl.querySelectorAll('[data-camp-accept]').forEach(b => b.onclick = async () => {
          try { await api(`/api/publisher/campaigns/${b.dataset.campAccept}/accept`, { method: 'POST', body: '{}' }); toast('Invitation accepted', 'success'); openSub('pub-active'); } catch (e) { toast(e.message, 'error'); }
        });
        pageEl.querySelectorAll('[data-camp-decline]').forEach(b => b.onclick = async () => {
          try { await api(`/api/publisher/campaigns/${b.dataset.campDecline}/decline`, { method: 'POST', body: '{}' }); toast('Invitation declined', 'info'); openSub(subPage); } catch (e) { toast(e.message, 'error'); }
        });
        return;
      }

      if (subPage === 'pub-active' || subPage === 'pub-deliveries') {
        pageEl.innerHTML = `<div class="page-head"><div><h1>${subPage === 'pub-deliveries' ? 'Deliveries & Proof' : 'Active Campaigns'}</h1><p>Use your tracking code and submit placement proof for advertiser review.</p></div></div>
        ${assignments.length ? `<div class="stack">${assignments.map(a => `<article class="panel campaign-card">
          <div class="camp-head"><div><strong>${esc(a.campaign_name)}</strong><small>${esc(a.advertiser_name)} · Tracking: <code>${esc(a.tracking_code || 'pending')}</code></small></div><span class="badge">${esc(a.reward_display)}</span></div>
          <form class="delivery-form" data-submit-assign="${esc(a.id)}">
            <div class="offer-form-row-2"><input name="published_url" placeholder="Published post/campaign URL" required><input name="tracking_reference" placeholder="Tracking / referral ID"></div>
            <input name="placement_notes" placeholder="Placement notes & summary">
            <button class="btn small primary">Submit Proof for Review</button>
          </form>
          ${(a.evidence || []).length ? `<div class="stack">${a.evidence.map(ev => `<div class="list-row"><small>${esc(ev.published_url || ev.placement_notes)}</small><span class="badge">${esc(ev.status)}</span></div>`).join('')}</div>` : ''}
        </article>`).join('')}</div>` : '<div class="empty panel">No active campaign assignments yet.</div>'}`;
        pageEl.querySelectorAll('[data-submit-assign]').forEach(f => f.onsubmit = async e => {
          e.preventDefault();
          const fd = new FormData(f);
          try {
            await api(`/api/publisher/assignments/${f.dataset.submitAssign}/submit`, { method: 'POST', body: JSON.stringify({ published_url: fd.get('published_url'), tracking_reference: fd.get('tracking_reference'), placement_notes: fd.get('placement_notes') }) });
            toast('Delivery proof submitted for advertiser verification', 'success');
            openSub(subPage);
          } catch (err) { toast(err.message, 'error'); }
        });
        return;
      }

      if (subPage === 'pub-earnings') {
        pageEl.innerHTML = `<div class="page-head"><div><h1>Publisher Earnings</h1><p>Pending, approved, settled, and rejected campaign rewards.</p></div></div>
        <div class="panel">${earnings.length ? earnings.map(e => `<div class="list-row"><div><strong>${esc(e.campaign_name)}</strong><small>${esc(e.advertiser_name)}</small></div><div><b>${esc(e.amount_display)}</b> <span class="badge">${esc(e.status)}</span></div></div>`).join('') : '<div class="empty">No earnings entries yet.</div>'}</div>`;
        return;
      }

      if (subPage === 'pub-activity') {
        pageEl.innerHTML = `<div class="page-head"><div><h1>Publisher Activity</h1><p>Audit trail for your publisher workspace.</p></div></div>
        <div class="panel">${activity.length ? activity.map(a => `<div class="list-row"><div><strong>${esc(a.action)}</strong><small>${esc(a.detail)}</small></div><span>${new Date((a.created_at || 0) * 1000).toLocaleString()}</span></div>`).join('') : '<div class="empty">No publisher activity yet.</div>'}</div>`;
        return;
      }

      pageEl.innerHTML = `<div class="page-head"><div><h1>Publisher ${esc(subPage.replace('pub-', ''))}</h1><p>Receiving wallet and Self ID settings follow your main A2A Trust & Finance setup.</p></div></div><div class="panel"><p>Impressions: <b>${analytics.impressions}</b> · Clicks: <b>${analytics.clicks}</b> · Approved: <b>${analytics.approved_conversions}</b></p></div>`;
    } catch (e) {
      pageEl.innerHTML = `<div class="empty panel">${esc(e.message || 'Could not load Publisher workspace')}</div>`;
    }
  }

  window.A2AAdWorkspaces = {
    ADV_NAV,
    PUB_NAV,
    openCreateOfferModal,
    workspaceSwitcherHtml,
    renderAdvertiserWorkspace,
    renderPublisherWorkspace,
  };
})();
