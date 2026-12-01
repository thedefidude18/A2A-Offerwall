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
      if (status && !status.textContent) status.textContent = 'Connecting securely to Privy…';
      const timeout = window.setTimeout(() => {
        if (button?.disabled && status) status.textContent = 'Privy is taking longer than expected. Check your connection and allowed app domain, then refresh.';
      }, 15000);
      return () => window.clearTimeout(timeout);
    }
    if (status?.textContent.startsWith('Connecting securely')) status.textContent = '';
    window.dispatchEvent(new Event('a2a-privy-ready'));
    const userId = user?.id;
    if (!authenticated || !userId || syncedUser.current === userId) return;
    let cancelled = false;
    syncedUser.current = userId;
    (async () => {
      try {
        const accessToken = await getAccessToken();
        const response = await fetch('/api/auth/privy', {
          method: 'POST',
          credentials: 'same-origin',
          headers: {Authorization: `Bearer ${accessToken}`}
        });
        const data = await response.json().catch(() => ({}));
        if (!response.ok) throw new Error(data.error || 'Privy sign-in could not be completed.');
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
    loginMethods: ['email', 'google', 'apple', 'passkey'],
    appearance: {theme: 'light', accentColor: '#5d3cdb', walletChainType: 'ethereum-only'},
    embeddedWallets: {ethereum: {createOnLogin: 'off'}, solana: {createOnLogin: 'off'}}
  }}><PrivyBridge /></PrivyProvider>;
}

createRoot(document.getElementById('privy-root')).render(<App />);

