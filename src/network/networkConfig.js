import { multiaddr } from '@multiformats/multiaddr';
import { getRecord, putRecord } from '../identity/storage.js';

const NETWORK_CONFIG_KEY = 'aetherNetworkConfig';

export const DEFAULT_NETWORK_CONFIG = {
  // Empty or operator-configurable independent nodes; zero mandatory creator servers
  bootstrapNodes: [],
  relayNodes: [],
  discovery: {
    enableDht: true,
    enableGossipSub: false,
    allowGlobalPresenceBroadcast: false
  },
  autoReconnect: true,
  maxReconnectAttempts: 5
};

export function isValidMultiaddr(addr) {
  if (typeof addr !== 'string' || !addr.trim()) return false;
  try {
    multiaddr(addr.trim());
    return true;
  } catch {
    return false;
  }
}

export async function loadNetworkConfig() {
  try {
    const saved = await getRecord('settings', NETWORK_CONFIG_KEY);
    if (saved && saved.value) {
      return {
        ...structuredClone(DEFAULT_NETWORK_CONFIG),
        ...saved.value,
        discovery: {
          ...DEFAULT_NETWORK_CONFIG.discovery,
          ...(saved.value.discovery || {})
        }
      };
    }
  } catch {
    // Fall back to defaults
  }
  return structuredClone(DEFAULT_NETWORK_CONFIG);
}

export async function saveNetworkConfig(config) {
  const sanitized = {
    ...structuredClone(DEFAULT_NETWORK_CONFIG),
    ...config,
    bootstrapNodes: (config.bootstrapNodes || []).filter((n) => isValidMultiaddr(n.multiaddr || n)),
    relayNodes: (config.relayNodes || []).filter((n) => isValidMultiaddr(n.multiaddr || n))
  };
  await putRecord('settings', { key: NETWORK_CONFIG_KEY, value: sanitized });
  return sanitized;
}

export function normalizeNodeList(entries) {
  return (entries || [])
    .map((entry) => (typeof entry === 'string' ? { multiaddr: entry.trim(), label: 'Custom Node', enabled: true } : entry))
    .filter((entry) => entry && entry.enabled !== false && isValidMultiaddr(entry.multiaddr))
    .map((entry) => entry.multiaddr.trim());
}
