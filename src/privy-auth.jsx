import React, {useEffect, useRef} from 'react';
import {createRoot} from 'react-dom/client';
import {PrivyProvider, usePrivy} from '@privy-io/react-auth';

const APP_ID = import.meta.env.VITE_PRIVY_APP_ID || 'cm8s0beg200jbava4d5szjlyc';

function PrivyBridge() {
  const {ready, authenticated, user, login, logout, getAccessToken} = usePrivy();
  const syncedUser = useRef('');

  useEffect(() => {
    window.openPrivyLogin = () => {
      if (!ready) return Promise.reject(new Error('Secure sign-in is still connecting. Try again shortly.'));
      return login();
    };
    window.logoutPrivy = logout;
  }, [ready, login, logout]);

  useEffect(() => {
    const button = document.getElementById('privy-login-button');
    const status = document.getElementById('auth-provider-error');
    if (button) button.disabled = false;
    if (!ready) {
      if (status && !status.textContent) {
        status.textContent = 'Connecting securely to Privy…';
        status.hidden = false;
        status.dataset.state = 'loading';
      }
      const timeout = window.setTimeout(() => {
        if (button?.disabled && status) {
          status.textContent = 'Privy is taking longer than expected. Check your connection and allowed app domain, then refresh.';
          status.dataset.state = 'error';
        }
      }, 15000);
      return () => window.clearTimeout(timeout);
    }
    if (status?.dataset.state === 'loading') {
      status.textContent = '';
      status.hidden = true;
      status.removeAttribute('data-state');
    }
    window.dispatchEvent(new Event('a2a-privy-ready'));
    const userId = user?.id;
    if (!authenticated || !userId || syncedUser.current === userId) return;
    let cancelled = false;
    syncedUser.current = userId;
    (async () => {
      try {
        let lastError;
        let sessionReady = false;
        for (let attempt = 0; attempt < 3; attempt += 1) {
          try {
            const accessToken = await getAccessToken();
            if (!accessToken) throw new Error('Privy did not provide an access token. Try signing in again.');
            const response = await fetch('/api/auth/privy', {
              method: 'POST',
              credentials: 'same-origin',
              headers: {Authorization: `Bearer ${accessToken}`, 'Content-Type': 'application/json'},
              body: JSON.stringify({
                email: user?.email?.address || user?.google?.email || '',
                wallet_address: user?.wallet?.address || user?.linkedAccounts?.find(a => a.type === 'wallet')?.address || ''
              })
            });
            const data = await response.json().catch(() => ({}));
            if (response.ok) {
              sessionReady = true;
              break;
            }
            const error = new Error(data.error || 'Privy sign-in could not be completed.');
            error.status = response.status;
            if (attempt === 2 || (response.status !== 401 && response.status !== 429 && response.status < 500)) throw error;
            lastError = error;
          } catch (error) {
            if (attempt === 2 || (error.status && error.status !== 401 && error.status !== 429 && error.status < 500)) throw error;
            lastError = error;
          }
          await new Promise(resolve => window.setTimeout(resolve, 500 * (attempt + 1)));
        }
        if (!sessionReady) throw lastError || new Error('Privy sign-in could not be completed.');
        if (!cancelled) window.dispatchEvent(new Event('a2a-privy-authenticated'));
      } catch (error) {
        syncedUser.current = '';
        window.dispatchEvent(new CustomEvent('a2a-auth-error', {detail: {message: error.message || 'Privy sign-in could not be completed.'}}));
      }
    })();
    return () => { cancelled = true; };
  }, [ready, authenticated, user?.id, getAccessToken]);

  return null;
}

function App() {
  return <PrivyProvider appId={APP_ID} config={{
    loginMethods: ['email', 'wallet', 'google', 'apple', 'passkey'],
    loginMethodsAndOrder: {
      primary: ['email', 'detected_ethereum_wallets', 'wallet_connect'],
      overflow: ['google', 'apple', 'passkey'],
    },
    walletConnectCloudProjectId: '6c91080350c7189220b7f7a314a87354',
    appearance: {theme: 'light', accentColor: '#5d3cdb', walletChainType: 'ethereum-only', showWalletLoginFirst: false},
    embeddedWallets: {ethereum: {createOnLogin: 'off'}, solana: {createOnLogin: 'off'}}
  }}><PrivyBridge /></PrivyProvider>;
}

createRoot(document.getElementById('privy-root')).render(<App />);
