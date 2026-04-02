/**
 * ButterFence API client for the VS Code extension.
 *
 * Calls POST /api/cli/scan on the ButterFence Cloud server.
 * Supports both single-file content scan and directory (zip) scan.
 */

import * as fs from 'fs';
import * as path from 'path';
import * as https from 'https';
import * as http from 'http';
import { URL } from 'url';

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

export interface ApiFinding {
    severity: string;   // CRITICAL | HIGH | MEDIUM | LOW
    title: string;
    resource: string;
    fix: string;
    file: string;
    line: number;
    detail: string;
}

export interface ScanResult {
    findings: ApiFinding[];
    total: number;
    critical_count: number;
    high_count: number;
    elapsed_ms: number;
}

export interface ApiConfig {
    baseUrl: string;
    apiKey: string;
    timeout?: number;  // ms, default 30000
}

// ---------------------------------------------------------------------------
// ButterfenceApi
// ---------------------------------------------------------------------------

export class ButterfenceApi {
    private readonly baseUrl: string;
    private readonly apiKey: string;
    private readonly timeout: number;

    constructor(config: ApiConfig) {
        this.baseUrl = config.baseUrl.replace(/\/$/, '');
        this.apiKey  = config.apiKey;
        this.timeout = config.timeout ?? 30_000;
    }

    /**
     * Scan raw file content. Uses the filename to determine the file type.
     */
    async scanContent(filePath: string, content: string): Promise<ScanResult> {
        const fileName = path.basename(filePath);
        // Base64-encode a minimal zip containing just this file
        const zipB64 = await _zipStringToBase64(content, fileName);
        return this._post({ zip_b64: zipB64, config: {} });
    }

    /**
     * Scan a local directory by zipping it and sending to /api/cli/scan.
     */
    async scanDirectory(dirPath: string): Promise<ScanResult> {
        const zipB64 = await _zipDirectoryToBase64(dirPath);
        return this._post({ zip_b64: zipB64, config: {} });
    }

    // ── Internal ─────────────────────────────────────────────────────────────

    private _post(payload: object): Promise<ScanResult> {
        return new Promise((resolve, reject) => {
            const body   = JSON.stringify(payload);
            const url    = new URL('/api/cli/scan', this.baseUrl);
            const isHttps = url.protocol === 'https:';
            const lib    = isHttps ? https : http;

            const options: http.RequestOptions = {
                hostname: url.hostname,
                port: url.port || (isHttps ? 443 : 80),
                path: url.pathname,
                method: 'POST',
                headers: {
                    'Content-Type': 'application/json',
                    'Content-Length': Buffer.byteLength(body),
                    ...(this.apiKey ? { 'Authorization': `Bearer ${this.apiKey}` } : {}),
                },
                timeout: this.timeout,
            };

            const req = lib.request(options, (res) => {
                let data = '';
                res.on('data', (chunk) => { data += chunk; });
                res.on('end', () => {
                    if (res.statusCode && res.statusCode >= 400) {
                        reject(new Error(`Server returned ${res.statusCode}: ${data.slice(0, 200)}`));
                        return;
                    }
                    try {
                        resolve(JSON.parse(data) as ScanResult);
                    } catch {
                        reject(new Error(`Invalid JSON response: ${data.slice(0, 200)}`));
                    }
                });
            });

            req.on('error', reject);
            req.on('timeout', () => {
                req.destroy();
                reject(new Error(`Request timed out after ${this.timeout}ms`));
            });

            req.write(body);
            req.end();
        });
    }
}

// ---------------------------------------------------------------------------
// Zip helpers (Node.js built-in zlib — no extra deps)
// ---------------------------------------------------------------------------

async function _zipStringToBase64(content: string, fileName: string): Promise<string> {
    // Build a minimal ZIP archive in memory using pure Node.js
    // (avoids requiring any npm zip package — the extension stays dependency-free)
    const buf = _buildZipBuffer([{ name: fileName, data: Buffer.from(content, 'utf-8') }]);
    return buf.toString('base64');
}

async function _zipDirectoryToBase64(dirPath: string): Promise<string> {
    const entries: Array<{ name: string; data: Buffer }> = [];

    function walk(dir: string, base: string): void {
        const items = fs.readdirSync(dir, { withFileTypes: true });
        for (const item of items) {
            if (item.name.startsWith('.') || item.name === 'node_modules') { continue; }
            const full = path.join(dir, item.name);
            const rel  = path.join(base, item.name).replace(/\\/g, '/');
            if (item.isDirectory()) {
                walk(full, rel);
            } else if (item.isFile()) {
                try {
                    entries.push({ name: rel, data: fs.readFileSync(full) });
                } catch {
                    // skip unreadable files
                }
            }
        }
    }

    walk(dirPath, '');

    const ENTRY_LIMIT = 500;
    const limited = entries.slice(0, ENTRY_LIMIT);

    const buf = _buildZipBuffer(limited);
    return buf.toString('base64');
}

/**
 * Build a minimal ZIP archive buffer (STORE compression, no zlib needed).
 * Sufficient for sending files to the server — the server handles decompression.
 */
function _buildZipBuffer(entries: Array<{ name: string; data: Buffer }>): Buffer {
    const localHeaders: Buffer[] = [];
    const centralDirs: Buffer[]  = [];
    let offset = 0;

    for (const entry of entries) {
        const nameBytes = Buffer.from(entry.name, 'utf-8');
        const crc32     = _crc32(entry.data);
        const size      = entry.data.length;

        // Local file header
        const localHeader = Buffer.alloc(30 + nameBytes.length);
        localHeader.writeUInt32LE(0x04034b50, 0);  // signature
        localHeader.writeUInt16LE(20, 4);           // version needed
        localHeader.writeUInt16LE(0, 6);            // flags
        localHeader.writeUInt16LE(0, 8);            // compression: STORE
        localHeader.writeUInt16LE(0, 10);           // mod time
        localHeader.writeUInt16LE(0, 12);           // mod date
        localHeader.writeUInt32LE(crc32, 14);       // crc32
        localHeader.writeUInt32LE(size, 18);        // compressed size
        localHeader.writeUInt32LE(size, 22);        // uncompressed size
        localHeader.writeUInt16LE(nameBytes.length, 26); // name length
        localHeader.writeUInt16LE(0, 28);           // extra length
        nameBytes.copy(localHeader, 30);

        // Central directory entry
        const centralDir = Buffer.alloc(46 + nameBytes.length);
        centralDir.writeUInt32LE(0x02014b50, 0);   // signature
        centralDir.writeUInt16LE(20, 4);            // version made by
        centralDir.writeUInt16LE(20, 6);            // version needed
        centralDir.writeUInt16LE(0, 8);             // flags
        centralDir.writeUInt16LE(0, 10);            // compression
        centralDir.writeUInt16LE(0, 12);            // mod time
        centralDir.writeUInt16LE(0, 14);            // mod date
        centralDir.writeUInt32LE(crc32, 16);        // crc32
        centralDir.writeUInt32LE(size, 20);         // compressed size
        centralDir.writeUInt32LE(size, 24);         // uncompressed size
        centralDir.writeUInt16LE(nameBytes.length, 28); // name length
        centralDir.writeUInt16LE(0, 30);            // extra length
        centralDir.writeUInt16LE(0, 32);            // comment length
        centralDir.writeUInt16LE(0, 34);            // disk start
        centralDir.writeUInt16LE(0, 36);            // internal attr
        centralDir.writeUInt32LE(0, 38);            // external attr
        centralDir.writeUInt32LE(offset, 42);       // local header offset
        nameBytes.copy(centralDir, 46);

        localHeaders.push(localHeader, entry.data);
        centralDirs.push(centralDir);
        offset += localHeader.length + size;
    }

    const centralDirBuf  = Buffer.concat(centralDirs);
    const centralDirSize = centralDirBuf.length;
    const centralDirOffset = offset;

    // End of central directory record
    const eocd = Buffer.alloc(22);
    eocd.writeUInt32LE(0x06054b50, 0);         // signature
    eocd.writeUInt16LE(0, 4);                   // disk number
    eocd.writeUInt16LE(0, 6);                   // disk with central dir
    eocd.writeUInt16LE(entries.length, 8);      // entries on disk
    eocd.writeUInt16LE(entries.length, 10);     // total entries
    eocd.writeUInt32LE(centralDirSize, 12);     // central dir size
    eocd.writeUInt32LE(centralDirOffset, 16);   // central dir offset
    eocd.writeUInt16LE(0, 20);                  // comment length

    return Buffer.concat([...localHeaders, centralDirBuf, eocd]);
}

/** Compute CRC-32 checksum (required by ZIP format). */
function _crc32(buf: Buffer): number {
    const table = _crcTable();
    let crc = 0xffffffff;
    for (let i = 0; i < buf.length; i++) {
        crc = table[(crc ^ buf[i]) & 0xff] ^ (crc >>> 8);
    }
    return (crc ^ 0xffffffff) >>> 0;
}

function _crcTable(): Uint32Array {
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
        let c = n;
        for (let k = 0; k < 8; k++) {
            c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
        }
        t[n] = c;
    }
    return t;
}
