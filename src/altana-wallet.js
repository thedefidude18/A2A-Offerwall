import { CELO, CELO_SEPOLIA, createClient, deserializeSession, serializeSession, signerFromPrivateKey } from '@altananetwork/sdk';
import { generatePrivateKey } from 'viem/accounts';
import { parseUnits } from 'viem';

const eventAttributionTag = (import.meta.env.VITE_CELO_ATTRIBUTION_TAG || 'celo_84584378579e').trim();
if (!/^celo_[a-z0-9_]{1,26}$/.test(eventAttributionTag)) throw new Error('Set a valid Celo event attribution tag before building the wallet client.');
const targetNetwork = (import.meta.env.VITE_ALTANA_NETWORK || 'celo-mainnet').trim().toLowerCase();
const useSepolia = targetNetwork === 'celo-sepolia';
const activeChain = useSepolia ? CELO_SEPOLIA : CELO;
const chainId = useSepolia ? 11142220 : 42220;
const network = useSepolia ? 'Celo Sepolia' : 'Celo Mainnet';
const client = createClient({ chains: [activeChain], defaultChainId: chainId, appCode: eventAttributionTag });

export async function createAgentWallet() {
  const wallet = await client.createPasskeyWallet({
    name: 'A2A Offerwall agent',
    rpId: location.hostname
  });
  return { address: wallet.address, network, chain_id: chainId };
}

export async function recoverAgentWallet() {
  const wallet = await client.recoverFromPasskey({ rpId: location.hostname });
  return { address: wallet.address, network, chain_id: chainId };
}

export async function authorizeAgentSession(onAuthorized, config) {
  const tokenOptions = {
    USDC: { address: '0xcebA9300f2b948710d2653dD7B07f33A8B32118C', decimals: 6 },
    USDT: { address: '0x48065fbBE25f71C9282ddf5e1cD6D6A887483D5e', decimals: 6 },
    CELO: { address: undefined, decimals: 18 }
  };
  const token = tokenOptions[config?.asset];
  const amount = String(config?.limit || '').trim();
  const period = String(config?.period || 'day');
  const expiryDays = Number(config?.expiryDays);
  const contracts = [...new Set(String(config?.contracts || '').split(/[\s,]+/).filter(Boolean).map(value => value.toLowerCase()))];
  if (!token || !/^\d+(\.\d+)?$/.test(amount) || !['day', 'week', 'month'].includes(period) || !Number.isInteger(expiryDays) || expiryDays < 1 || expiryDays > 30) {
    throw new Error('Enter a positive spend cap, approved token, period, and expiry between 1 and 30 days.');
  }
  if (!contracts.length || contracts.length > 10 || contracts.some(address => !/^0x[a-f0-9]{40}$/.test(address))) {
    throw new Error('Add 1 to 10 valid contract addresses to the call allowlist.');
  }
  const limit = parseUnits(amount, token.decimals);
  if (limit <= 0n) throw new Error('Spend cap must be greater than zero.');
  const calls = contracts.map(to => ({ to }));
  const spend = [token.address ? { token: token.address, limit, period } : { limit, period }];
  const expiresAt = Math.floor(Date.now() / 1000) + expiryDays * 24 * 60 * 60;
  const wallet = await client.recoverFromPasskey({ rpId: location.hostname });
  const sessionPrivateKey = generatePrivateKey();
  const permissions = { calls, spend };
  const session = await client.grantSession({
    wallet,
    signer: wallet.signer,
    sessionSigner: signerFromPrivateKey(sessionPrivateKey),
    permissions,
    expiry: expiresAt,
    chainId
  });
  if (session.status !== 'granted') throw new Error('Altana did not confirm the session grant. No agent permissions were stored.');
  await Promise.all([session.registration, session.cacheSync]);
  let identity = (session.agentIdentities || []).find(item => item.chainId === chainId && item.status === 'registered');
  if (!identity?.agentId) {
    identity = await client.registerAgentIdentity({ wallet, signer: wallet.signer, chainId });
  }
  if (identity?.status !== 'registered' || !identity.agentId || !identity.transactionHash) {
    try { await client.revokeSession({ wallet, signer: wallet.signer, session }); } catch {}
    throw new Error(identity?.reason || 'The wallet session was granted, but Celo ERC-8004 identity registration was not confirmed. Retry wallet setup.');
  }
  const serialized=serializeSession(session);
  const payload={
    address: wallet.address,
    network,
    chain_id: chainId,
    key_id: session.keyId,
    public_key: session.publicKey,
    transaction_hash: session.transactionHash,
    erc8004_agent_id: String(identity.agentId),
    erc8004_transaction_hash: identity.transactionHash,
    expires_at: expiresAt,
    permissions: { calls, spend: spend.map(item => ({ ...item, limit: item.limit.toString() })) },
    session_metadata: typeof serialized==='string'?serialized:JSON.stringify(serialized),
    session_private_key: sessionPrivateKey
  };
  try{return await onAuthorized(payload)}catch(error){
    try{await client.revokeSession({wallet,signer:wallet.signer,session})}catch{}
    throw error;
  }
}

export async function revokeAgentSession(sessionMetadata, privateKey) {
  const wallet = await client.recoverFromPasskey({ rpId: location.hostname });
  const serialized = typeof sessionMetadata === 'string' ? JSON.parse(sessionMetadata) : sessionMetadata;
  const session = deserializeSession(serialized, signerFromPrivateKey(privateKey));
  const result = await client.revokeSession({ wallet, signer: wallet.signer, session });
  if (result.status !== 'revoked') throw new Error('Altana did not confirm that this session was revoked.');
  const txHash = result.transactionHash || result.legs.find(leg => leg.transactionHash)?.transactionHash;
  if (!txHash) throw new Error('Altana confirmed the revoke without returning a transaction hash. Refresh session state before continuing.');
  return { key_id: session.keyId, transaction_hash: txHash };
}

window.A2AAltanaWallet = { createAgentWallet, recoverAgentWallet, authorizeAgentSession, revokeAgentSession, network, chainId };
