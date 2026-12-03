document.addEventListener('click', async event => {
  const createButton = event.target.closest('[data-wallet-create],[data-wallet-recover]');
  if (createButton) {
    event.stopImmediatePropagation();
    const agentId = createButton.dataset.walletCreate || createButton.dataset.walletRecover;
    const recover = Boolean(createButton.dataset.walletRecover);
    createButton.disabled = true;
    createButton.textContent = recover ? 'Find your Altana passkey…' : 'Waiting for your passkey…';
    try {
      await import('/assets/altana/altana-wallet.js');
      const altana = window.A2AAltanaWallet;
      if (!altana) throw new Error('Altana wallet SDK did not initialize. Reload the page and try again.');
      const wallet = recover ? await altana.recoverAgentWallet() : await altana.createAgentWallet();
      await api(`/api/agents/${encodeURIComponent(agentId)}/wallet/associate`, {
        method: 'POST', body: JSON.stringify(wallet)
      });
      await loadData();
      state.selectedAgentId = agentId;
      state.agentTab = 'wallet';
      render();
      toast(recover ? 'Existing passkey wallet associated. Authorize this agent’s scoped session next.' : 'Passkey wallet created. Authorize its limited session to continue.');
    } catch (error) {
      toast(error.message || 'Could not create the Altana passkey wallet.');
      createButton.disabled = false;
      createButton.textContent = recover ? 'Recover existing wallet' : 'Create passkey wallet';
    }
    return;
  }

  const copyButton = event.target.closest('[data-wallet-copy]');
  if (copyButton) {
    event.stopImmediatePropagation();
    try {
      await navigator.clipboard.writeText(copyButton.dataset.walletCopy || '');
      toast('Celo wallet address copied.');
    } catch {
      toast('Could not copy the wallet address.');
    }
    return;
  }

  const sessionButton = event.target.closest('[data-wallet-session]');
  const revokeButton = event.target.closest('[data-wallet-revoke]');
  if (!sessionButton && !revokeButton) return;
  event.stopImmediatePropagation();
  if (revokeButton) {
    const agentId = revokeButton.dataset.walletRevoke;
    const sessionId = revokeButton.dataset.sessionId;
    if (!window.confirm('Revoke this Altana session on Celo? The agent will lose its scoped authority.')) return;
    revokeButton.disabled = true;
    try {
      const material = await api(`/api/agents/${encodeURIComponent(agentId)}/wallet/sessions/${encodeURIComponent(sessionId)}/revoke-material`);
      await import('/assets/altana/altana-wallet.js');
      const altana = window.A2AAltanaWallet;
      if (!altana) throw new Error('Altana wallet SDK did not initialize. Reload the page and try again.');
      const receipt = await altana.revokeAgentSession(material.session_metadata, material.session_private_key);
      await api(`/api/agents/${encodeURIComponent(agentId)}/wallet/sessions/${encodeURIComponent(sessionId)}/owner-revoke`, {
        method: 'POST', body: JSON.stringify(receipt)
      });
      await loadData();
      state.selectedAgentId = agentId;
      state.agentTab = 'wallet';
      render();
      toast('Altana session revoked on Celo.');
    } catch (error) {
      toast(error.message || 'Could not revoke the Altana session.');
      revokeButton.disabled = false;
    }
    return;
  }
  const agentId = sessionButton.dataset.walletSession;
  sessionButton.disabled = true;
  sessionButton.textContent = 'Approve with your passkey…';
  try {
    if (!state.tracks?.wallet?.session_secret_storage) {
      throw new Error('Secure agent-session storage is not configured. Ask the operator to set A2A_SECRET_ENCRYPTION_KEY.');
    }
    await import('/assets/altana/altana-wallet.js');
    const altana = window.A2AAltanaWallet;
    if (!altana) throw new Error('Altana wallet SDK did not initialize. Reload the page and try again.');
    const configRoot = sessionButton.closest('.agent-info-card');
    const config = {
      asset: configRoot.querySelector('[data-session-asset]')?.value,
      limit: configRoot.querySelector('[data-session-limit]')?.value,
      period: configRoot.querySelector('[data-session-period]')?.value,
      expiryDays: configRoot.querySelector('[data-session-expiry]')?.value,
      contracts: configRoot.querySelector('[data-session-contracts]')?.value
    };
    await altana.authorizeAgentSession(payload => api(`/api/agents/${encodeURIComponent(agentId)}/wallet/owner-authorize`, {
      method: 'POST', body: JSON.stringify(payload)
    }), config);
    await loadData();
    state.selectedAgentId = agentId;
    state.agentTab = 'wallet';
    render();
    toast('Scoped Celo session authorized. Review the limits before activating the agent.');
  } catch (error) {
    toast(error.message || 'The wallet session was not authorized.');
    sessionButton.disabled = false;
    sessionButton.textContent = 'Grant access to this agent';
  }
}, true);
