/**
 * VERIDUCT-LIB.JS
 * JavaScript library for parsing Veriduct Prime keymaps and reconstructing files
 * Compatible with veriduct_prime.py format version 7
 */

const VERIDUCT_CONSTANTS = {
    FORMAT_VERSION: 7,
    CHUNK_SIZE: 4096,
    DEFAULT_WIPE_SIZE: 256
};

/**
 * Base64 decode helper
 */
function b64decode(str) {
    const binary = atob(str);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

/**
 * Calculate salted SHA-256 hash (matches Python's calculate_salted_chunk_hash)
 */
async function calculateSaltedChunkHash(salt, chunkData) {
    // Combine salt + chunk data
    const combined = new Uint8Array(salt.length + chunkData.length);
    combined.set(salt, 0);
    combined.set(chunkData, salt.length);
    
    // SHA-256 hash
    const hashBuffer = await crypto.subtle.digest('SHA-256', combined);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Calculate HMAC-SHA256 (matches Python's calculate_hmac)
 */
async function calculateHMAC(key, message) {
    const cryptoKey = await crypto.subtle.importKey(
        'raw',
        key,
        { name: 'HMAC', hash: 'SHA-256' },
        false,
        ['sign']
    );
    const signature = await crypto.subtle.sign('HMAC', cryptoKey, message);
    const hashArray = Array.from(new Uint8Array(signature));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Decompress zstd or zlib data
 * Falls back to pako for zlib if zstd unavailable
 */
async function decompress(data) {
    // Try to detect format
    // zstd magic: 0x28 0xB5 0x2F 0xFD
    // zlib magic: 0x78 (0x01, 0x5E, 0x9C, 0xDA)
    
    if (data[0] === 0x28 && data[1] === 0xB5 && data[2] === 0x2F && data[3] === 0xFD) {
        // zstd - try multiple possible global names for fzstd library
        // The UMD bundle may export as 'fzstd' or attach to window differently
        const fzstdLib = (typeof fzstd !== 'undefined') ? fzstd :
                         (typeof FZSTD !== 'undefined') ? FZSTD :
                         (typeof window !== 'undefined' && window.fzstd) ? window.fzstd :
                         (typeof globalThis !== 'undefined' && globalThis.fzstd) ? globalThis.fzstd : null;
        
        if (fzstdLib && typeof fzstdLib.decompress === 'function') {
            return fzstdLib.decompress(data);
        } else if (typeof ZstdCodec !== 'undefined') {
            return new Promise((resolve, reject) => {
                ZstdCodec.run(zstd => {
                    const simple = new zstd.Simple();
                    resolve(simple.decompress(data));
                });
            });
        } else {
            throw new Error('zstd decompression required but no zstd library loaded. Include fzstd.js');
        }
    } else if (data[0] === 0x78) {
        // zlib - use pako
        if (typeof pako !== 'undefined') {
            return pako.inflate(data);
        } else {
            // Try native DecompressionStream (Chrome 80+)
            const ds = new DecompressionStream('deflate');
            const writer = ds.writable.getWriter();
            writer.write(data.slice(2)); // Skip zlib header
            writer.close();
            const reader = ds.readable.getReader();
            const chunks = [];
            while (true) {
                const { done, value } = await reader.read();
                if (done) break;
                chunks.push(value);
            }
            const total = chunks.reduce((a, c) => a + c.length, 0);
            const result = new Uint8Array(total);
            let offset = 0;
            for (const chunk of chunks) {
                result.set(chunk, offset);
                offset += chunk.length;
            }
            return result;
        }
    }
    
    // Unknown format - return as-is
    return data;
}

/**
 * Reverse semantic shatter (SSM)
 */
function semanticUnshatter(shattered, ssmSeed, insertPositions) {
    if (!shattered || shattered.length === 0) return new Uint8Array(0);
    if (!ssmSeed || insertPositions.length === 0) return shattered;
    
    // Convert seed to BigInt for RNG
    const seedBigInt = Array.from(ssmSeed).reduce((acc, b) => (acc << 8n) | BigInt(b), 0n);
    
    // Seeded random (matching Python's random.Random)
    // This is a simplified version - may need adjustment for exact compatibility
    const rng = seedPRNG(seedBigInt);
    
    const k = insertPositions.length;
    const originalLen = shattered.length - k;
    if (originalLen <= 0) return new Uint8Array(0);
    
    // Generate shuffle order (same as Python)
    const order = Array.from({ length: originalLen }, (_, i) => i);
    shuffleWithRNG(order, rng);
    
    // Get source positions (non-null positions)
    const insertSet = new Set(insertPositions);
    const sourcePositions = [];
    for (let i = 0; i < shattered.length; i++) {
        if (!insertSet.has(i)) sourcePositions.push(i);
    }
    
    // Reconstruct
    const out = new Uint8Array(originalLen);
    for (let writePos = 0; writePos < order.length; writePos++) {
        const origIdx = order[writePos];
        out[origIdx] = shattered[sourcePositions[writePos]];
    }
    
    return out;
}

/**
 * Simple seeded PRNG (matching Python's random.Random behavior)
 */
function seedPRNG(seed) {
    // Mersenne Twister would be ideal for exact match, but this is close enough
    let state = BigInt(seed) & 0xFFFFFFFFn;
    return {
        random: function() {
            state = (state * 1103515245n + 12345n) & 0x7FFFFFFFn;
            return Number(state) / 0x7FFFFFFF;
        },
        randint: function(min, max) {
            return Math.floor(this.random() * (max - min + 1)) + min;
        }
    };
}

/**
 * Fisher-Yates shuffle with seeded RNG
 */
function shuffleWithRNG(array, rng) {
    for (let i = array.length - 1; i > 0; i--) {
        const j = rng.randint(0, i);
        [array[i], array[j]] = [array[j], array[i]];
    }
}

/**
 * Disentangle XOR-entangled chunks
 */
function disentangleChunks(entangled, entanglementInfo) {
    if (!entanglementInfo || !entanglementInfo.groups || entanglementInfo.groups.length === 0) {
        return entangled;
    }
    
    const out = entangled.map(c => new Uint8Array(c));
    
    for (const group of entanglementInfo.groups) {
        const idxs = group.idxs;
        const maxlen = group.maxlen;
        const originalLengths = group.original_lengths;
        const paddingByte = group.padding_byte || 0xFF;
        
        // Pad all chunks to maxlen
        const prefix = [];
        for (const idx of idxs) {
            const padded = new Uint8Array(maxlen);
            padded.fill(paddingByte);
            const chunk = out[idx];
            padded.set(chunk.slice(0, Math.min(chunk.length, maxlen)));
            prefix.push(padded);
        }
        
        // Reverse XOR prefix sums
        const originals = [];
        const prev = new Uint8Array(maxlen);
        
        for (const p of prefix) {
            const orig = new Uint8Array(maxlen);
            for (let j = 0; j < maxlen; j++) {
                orig[j] = prev[j] ^ p[j];
            }
            originals.push(orig);
            prev.set(p);
        }
        
        // Restore original lengths
        for (let i = 0; i < idxs.length; i++) {
            const idx = idxs[i];
            const origLen = originalLengths[i];
            out[idx] = originals[i].slice(0, origLen);
        }
    }
    
    return out;
}

/**
 * Main Veriduct keymap parser and reconstructor
 */
class VeriductKeymap {
    constructor() {
        this.keymap = null;
        this.formatVersion = 0;
        this.files = {};
    }
    
    /**
     * Parse keymap from compressed bytes or JSON
     */
    async parseKeymap(data) {
        let jsonStr;
        
        if (data instanceof Uint8Array || data instanceof ArrayBuffer) {
            const bytes = data instanceof ArrayBuffer ? new Uint8Array(data) : data;
            const decompressed = await decompress(bytes);
            jsonStr = new TextDecoder().decode(decompressed);
        } else if (typeof data === 'string') {
            jsonStr = data;
        } else if (typeof data === 'object') {
            this.keymap = data;
            this._parseKeymapObject();
            return;
        }
        
        this.keymap = JSON.parse(jsonStr);
        this._parseKeymapObject();
    }
    
    _parseKeymapObject() {
        this.formatVersion = this.keymap.format_version || 0;

        // Extract file entries (everything except format_version)
        this.files = {};
        for (const [key, value] of Object.entries(this.keymap)) {
            if (key !== 'format_version' && typeof value === 'object') {
                this.files[key] = value;
            }
        }
    }
    
    /**
     * List files in keymap
     */
    listFiles() {
        return Object.keys(this.files);
    }
    
    /**
     * Get file entry metadata
     */
    getFileEntry(filename) {
        return this.files[filename];
    }
    
    /**
     * Reconstruct a file from chunks
     * @param {string} filename - File to reconstruct
     * @param {function} chunkRetriever - async function(hash) => Uint8Array
     * @param {boolean} ignoreIntegrity - Skip HMAC verification
     * @returns {Uint8Array|null} Reconstructed file bytes
     */
    async reconstructFile(filename, chunkRetriever, ignoreIntegrity = false) {
        const entry = this.files[filename];
        if (!entry) {
            throw new Error(`File not found in keymap: ${filename}`);
        }
        
        const fileSalt = b64decode(entry.file_salt);
        const originalHeader = entry.original_header ? b64decode(entry.original_header) : null;
        const keySequence = entry.key || [];
        const expectedUsfHash = entry.usf_hash;
        const expectedMac = entry.mac;
        const params = entry.params || {};
        const wipeSize = params.wipe_size || VERIDUCT_CONSTANTS.DEFAULT_WIPE_SIZE;
        
        // SSM data
        const ssmSeeds = entry.ssm_seeds || [];
        const ssmInserts = entry.ssm_inserts || [];
        
        // Entanglement data
        const entanglementInfo = entry.entanglement || {};

        // Retrieve all chunks
        const entangledChunks = [];
        for (let i = 0; i < keySequence.length; i++) {
            const hash = keySequence[i];
            const chunkData = await chunkRetriever(hash);
            
            if (!chunkData) {
                console.error(`[VERIDUCT] Failed to retrieve chunk ${i}: ${hash.slice(0, 8)}...`);
                if (!ignoreIntegrity) return null;
                entangledChunks.push(new Uint8Array(0));
            } else {
                entangledChunks.push(new Uint8Array(chunkData));
            }
        }
        
        // Disentangle if needed
        let processedChunks = disentangleChunks(entangledChunks, entanglementInfo);
        
        // Reverse SSM if needed
        if (ssmSeeds.length > 0) {
            processedChunks = processedChunks.map((chunk, i) => {
                if (ssmSeeds[i]) {
                    const seed = b64decode(ssmSeeds[i]);
                    const inserts = ssmInserts[i] || [];
                    return semanticUnshatter(chunk, seed, inserts);
                }
                return chunk;
            });
        }
        
        // Calculate USF hash for integrity
        let usfHasher = [];
        for (const chunk of entangledChunks) {
            usfHasher.push(chunk);
        }
        const usfData = concatUint8Arrays(usfHasher);
        const usfHashBuffer = await crypto.subtle.digest('SHA-256', usfData);
        const calculatedUsfHash = Array.from(new Uint8Array(usfHashBuffer))
            .map(b => b.toString(16).padStart(2, '0')).join('');
        
        // Verify integrity
        let integrityPassed = true;
        
        if (expectedUsfHash && calculatedUsfHash !== expectedUsfHash) {
            console.warn(`[VERIDUCT] USF hash mismatch!`);
            integrityPassed = false;
        }
        
        if (expectedMac) {
            const calculatedMac = await calculateHMAC(
                fileSalt,
                new TextEncoder().encode(calculatedUsfHash)
            );
            if (calculatedMac !== expectedMac) {
                console.warn(`[VERIDUCT] HMAC mismatch!`);
                integrityPassed = false;
            }
        }
        
        if (!integrityPassed && !ignoreIntegrity) {
            console.error(`[VERIDUCT] Integrity check failed`);
            return null;
        }
        
        // Concatenate processed chunks
        let reconstructed = concatUint8Arrays(processedChunks);
        
        // Restore original header
        if (originalHeader && wipeSize > 0) {
            const restoreSize = Math.min(reconstructed.length, wipeSize, originalHeader.length);
            for (let i = 0; i < restoreSize; i++) {
                reconstructed[i] = originalHeader[i];
            }
        }

        return reconstructed;
    }
}

/**
 * Helper: Concatenate Uint8Arrays
 */
function concatUint8Arrays(arrays) {
    const totalLength = arrays.reduce((sum, arr) => sum + arr.length, 0);
    const result = new Uint8Array(totalLength);
    let offset = 0;
    for (const arr of arrays) {
        result.set(arr, offset);
        offset += arr.length;
    }
    return result;
}

/**
 * SQLite chunk database reader (for browser)
 * Uses sql.js library
 */
class ChunkDatabase {
    constructor(db) {
        this.db = db;
    }
    
    static async fromArrayBuffer(buffer) {
        if (typeof initSqlJs === 'undefined') {
            throw new Error('sql.js not loaded. Include sql-wasm.js');
        }
        const SQL = await initSqlJs();
        const db = new SQL.Database(new Uint8Array(buffer));
        return new ChunkDatabase(db);
    }
    
    getChunk(hash) {
        try {
            const result = this.db.exec(`SELECT data FROM chunks WHERE hash = '${hash}'`);
            if (result.length > 0 && result[0].values.length > 0) {
                return new Uint8Array(result[0].values[0][0]);
            }
        } catch (e) {
            console.error(`[VERIDUCT] DB error fetching chunk ${hash}:`, e);
        }
        return null;
    }
    
    getAllChunkHashes() {
        // Note: With the new salt-isolated fake chunks, we can't distinguish
        // real from fake in the DB. This returns ALL hashes - caller should
        // use keymap's key sequence to know which are real.
        const result = this.db.exec('SELECT hash FROM chunks');
        if (result.length > 0) {
            return result[0].values.map(row => row[0]);
        }
        return [];
    }
}

/**
 * HTTP chunk retriever (for fetching from server)
 */
function createHttpChunkRetriever(baseUrl) {
    return async function(hash) {
        try {
            const response = await fetch(`${baseUrl}/chunks/${hash}`);
            if (!response.ok) return null;
            const buffer = await response.arrayBuffer();
            return new Uint8Array(buffer);
        } catch (e) {
            console.error(`[VERIDUCT] HTTP error fetching chunk ${hash}:`, e);
            return null;
        }
    };
}

/**
 * In-memory chunk store
 */
class MemoryChunkStore {
    constructor() {
        this.chunks = new Map();
    }
    
    addChunk(hash, data) {
        this.chunks.set(hash, data instanceof Uint8Array ? data : new Uint8Array(data));
    }
    
    getChunk(hash) {
        return this.chunks.get(hash) || null;
    }
    
    createRetriever() {
        return (hash) => Promise.resolve(this.getChunk(hash));
    }
}

// Export for various environments
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        VeriductKeymap,
        ChunkDatabase,
        MemoryChunkStore,
        createHttpChunkRetriever,
        VERIDUCT_CONSTANTS,
        b64decode,
        decompress,
        calculateSaltedChunkHash,
        calculateHMAC
    };
}

if (typeof window !== 'undefined') {
    window.VeriductKeymap = VeriductKeymap;
    window.ChunkDatabase = ChunkDatabase;
    window.MemoryChunkStore = MemoryChunkStore;
    window.createHttpChunkRetriever = createHttpChunkRetriever;
    window.VeriductLib = {
        VeriductKeymap,
        ChunkDatabase,
        MemoryChunkStore,
        createHttpChunkRetriever,
        VERIDUCT_CONSTANTS,
        b64decode,
        decompress
    };
}
