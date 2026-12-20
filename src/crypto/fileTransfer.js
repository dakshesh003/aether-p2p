// Resilient Integrity-Verified File Transfer Manager
// - Supports multiple concurrent transfers
// - Whole-file SHA-256 verification
// - Chunk tracking & missing-chunk resume requests after network interruptions

import { sha256, uint8ToBase64, base64ToUint8, uint8ToHex } from '../utils/encoding.js';

export const DEFAULT_CHUNK_SIZE = 16384;

export function createFileTransferManager({ chunkSize = DEFAULT_CHUNK_SIZE } = {}) {
  const outgoing = new Map();
  const incoming = new Map();

  async function prepareOutgoingFile(fileBytes, { fileId, name, mimeType = 'application/octet-stream' }) {
    const bytes = fileBytes instanceof Uint8Array ? fileBytes : new Uint8Array(fileBytes);
    const totalChunks = Math.max(1, Math.ceil(bytes.byteLength / chunkSize));
    const fileHashHex = uint8ToHex(await sha256(bytes));

    const meta = {
      type: 'file-meta',
      fileId,
      name,
      mimeType,
      size: bytes.byteLength,
      totalChunks,
      chunkSize,
      sha256: fileHashHex
    };

    outgoing.set(fileId, { meta, bytes });
    return meta;
  }

  async function getOutgoingChunkPacket(fileId, index) {
    const entry = outgoing.get(fileId);
    if (!entry) throw new Error(`Unknown outgoing fileId: ${fileId}`);
    if (index < 0 || index >= entry.meta.totalChunks) {
      throw new Error(`Chunk index out of bounds: ${index}`);
    }
    const start = index * entry.meta.chunkSize;
    const end = Math.min(entry.bytes.byteLength, start + entry.meta.chunkSize);
    const slice = entry.bytes.subarray(start, end);
    const chunkSha256 = uint8ToHex(await sha256(slice));
    return {
      type: 'file-chunk',
      fileId,
      index,
      sha256: chunkSha256,
      dataB64: uint8ToBase64(slice)
    };
  }

  function registerIncomingMeta(meta) {
    if (!meta || !meta.fileId || !Number.isInteger(meta.totalChunks) || meta.totalChunks < 1) {
      throw new Error('Invalid incoming file metadata.');
    }
    const existing = incoming.get(meta.fileId);
    if (existing && existing.meta.sha256 === meta.sha256) {
      // Preserve already received chunks if re-negotiating after reconnect
      return existing;
    }
    const state = {
      meta,
      chunks: new Array(meta.totalChunks).fill(null),
      receivedCount: 0,
      completed: false,
      verified: false
    };
    incoming.set(meta.fileId, state);
    return state;
  }

  async function receiveIncomingChunk(packet) {
    const state = incoming.get(packet.fileId);
    if (!state) throw new Error(`No transfer registered for fileId ${packet.fileId}`);
    if (packet.index < 0 || packet.index >= state.meta.totalChunks) {
      throw new Error(`Invalid chunk index ${packet.index}`);
    }

    const chunkBytes = base64ToUint8(packet.dataB64);
    if (packet.sha256) {
      const actualHash = uint8ToHex(await sha256(chunkBytes));
      if (actualHash !== packet.sha256) {
        throw new Error(`Chunk ${packet.index} SHA-256 mismatch (corrupted in transit).`);
      }
    }

    if (state.chunks[packet.index] === null) {
      state.chunks[packet.index] = chunkBytes;
      state.receivedCount++;
    }

    const progress = Math.round((state.receivedCount / state.meta.totalChunks) * 100);
    if (state.receivedCount === state.meta.totalChunks && !state.completed) {
      const totalSize = state.chunks.reduce((acc, c) => acc + c.byteLength, 0);
      const assembled = new Uint8Array(totalSize);
      let offset = 0;
      for (const c of state.chunks) {
        assembled.set(c, offset);
        offset += c.byteLength;
      }
      const actualFileHash = uint8ToHex(await sha256(assembled));
      state.completed = true;
      state.verified = actualFileHash === state.meta.sha256;
      if (!state.verified) {
        throw new Error(`Whole-file SHA-256 verification failed for ${state.meta.name}`);
      }
      return {
        done: true,
        verified: true,
        progress: 100,
        bytes: assembled,
        meta: state.meta
      };
    }

    return {
      done: false,
      verified: false,
      progress,
      receivedCount: state.receivedCount,
      totalChunks: state.meta.totalChunks
    };
  }

  function getMissingChunkIndices(fileId) {
    const state = incoming.get(fileId);
    if (!state) return [];
    const missing = [];
    for (let i = 0; i < state.chunks.length; i++) {
      if (state.chunks[i] === null) missing.push(i);
    }
    return missing;
  }

  return {
    prepareOutgoingFile,
    getOutgoingChunkPacket,
    registerIncomingMeta,
    receiveIncomingChunk,
    getMissingChunkIndices
  };
}
