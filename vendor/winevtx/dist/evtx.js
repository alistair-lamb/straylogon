import { ParseContext, debug, filetimeToUnixtime, mapToObject, } from "./parse-context.js";
import { parseBinXML } from "./binxml.js";
const EVTX_HEADER_MAGIC = "ElfFile\x00";
const EVTX_CHUNK_HEADER_MAGIC = "ElfChnk\x00";
const EVTX_CHUNK_HEADER_SIZE = 0x200;
const EVTX_CHUNK_SIZE = 0x10000; // 64KB
const EVTX_EVENT_RECORD_MAGIC = "\x2a\x2a\x00\x00";
const EVTX_EVENT_RECORD_SIZE = 24;
const EVTX_FILE_HEADER_SIZE = 128;
function parseEVTXHeader(buf) {
    return {
        magic: buf.subarray(0, 8).toString("ascii"),
        firstChunk: buf.readBigUInt64LE(8),
        lastChunk: buf.readBigUInt64LE(16),
        nextRecordID: buf.readBigUInt64LE(24),
        headerSize: buf.readUInt32LE(32),
        minorVersion: buf.readUInt16LE(36),
        majorVersion: buf.readUInt16LE(38),
        headerBlockSize: buf.readUInt16LE(40),
        chunkCount: buf.readUInt16LE(42),
        fileFlags: buf.readUInt32LE(120),
        checkSum: buf.readUInt32LE(124),
    };
}
function parseChunkHeader(buf) {
    return {
        magic: buf.subarray(0, 8).toString("ascii"),
        firstEventRecNumber: buf.readBigUInt64LE(8),
        lastEventRecNumber: buf.readBigUInt64LE(16),
        firstEventRecID: buf.readBigUInt64LE(24),
        lastEventRecID: buf.readBigUInt64LE(32),
        headerSize: buf.readUInt32LE(40),
        lastEventRecOffset: buf.readUInt32LE(44),
        eventRecordCheckSum: buf.readUInt32LE(52),
        checkSum: buf.readUInt32LE(124),
    };
}
function readEventRecordHeader(buf, offset) {
    return {
        magic: buf.subarray(offset, offset + 4).toString("binary"),
        size: buf.readUInt32LE(offset + 4),
        recordID: buf.readBigUInt64LE(offset + 8),
        fileTime: buf.readBigUInt64LE(offset + 16),
    };
}
/** Wrap a Buffer as a DataSource (zero-copy, for small files / tests). */
export function bufferDataSource(buf) {
    return {
        size: buf.length,
        readAt(offset, size) {
            return Promise.resolve(buf.subarray(offset, offset + size));
        },
    };
}
// --- Low-level I/O helpers ---
/** Validate a header buffer that has already been read. */
function validateFileHeader(buf) {
    if (buf.length < EVTX_FILE_HEADER_SIZE) {
        throw new Error("File too small to be an EVTX file");
    }
    const header = parseEVTXHeader(buf);
    if (header.magic !== EVTX_HEADER_MAGIC) {
        throw new Error("File is not an EVTX file (wrong magic).");
    }
    if (!isSupported(header.minorVersion, header.majorVersion)) {
        throw new Error(`Unsupported EVTX version: ${header.majorVersion}.${header.minorVersion}`);
    }
    return header;
}
function isSupported(minor, major) {
    if (major === 3) {
        return minor === 0 || minor === 1 || minor === 2;
    }
    return false;
}
// --- Chunk-level helpers ---
/** Validate a chunk buffer and parse its header. Returns null if invalid. */
function validateChunk(buf) {
    if (buf.length < EVTX_CHUNK_HEADER_SIZE) {
        return null;
    }
    const header = parseChunkHeader(buf);
    if (header.magic !== EVTX_CHUNK_HEADER_MAGIC) {
        return null;
    }
    if (header.lastEventRecID === 0xffffffffffffffffn) {
        return null;
    }
    return { header, buf };
}
function* parseRecordsFromChunkBuf(chunkBuf, chunkHeader, startRecordId) {
    const chunk = { header: chunkHeader, offset: 0 };
    const ctx = new ParseContext(chunk);
    ctx.buff = chunkBuf;
    ctx.offset = EVTX_CHUNK_HEADER_SIZE;
    const firstRec = Number(chunkHeader.firstEventRecNumber);
    const lastRec = Number(chunkHeader.lastEventRecNumber);
    let count = 0;
    for (let i = firstRec; i <= lastRec; i++) {
        const startOfRecord = ctx.getOffset();
        ctx.buff = chunkBuf;
        if (ctx.getOffset() + EVTX_EVENT_RECORD_SIZE > chunkBuf.length) {
            break;
        }
        const recHeaderBuf = ctx.consumeBytes(EVTX_EVENT_RECORD_SIZE);
        const header = readEventRecordHeader(recHeaderBuf, 0);
        if (header.magic !== EVTX_EVENT_RECORD_MAGIC) {
            break;
        }
        if (header.size < EVTX_EVENT_RECORD_SIZE ||
            startOfRecord + header.size > chunkBuf.length) {
            break;
        }
        // Limit parsing to this record so corrupted data can't run into the rest of the chunk
        ctx.buff = chunkBuf.subarray(0, startOfRecord + header.size);
        let event;
        try {
            const template = ctx.newTemplate(0);
            parseBinXML(ctx, false);
            event = template.expand(null);
        }
        catch (err) {
            debug("Skipping corrupted record %d: %s", Number(header.recordID), String(err));
            ctx.setOffset(startOfRecord + header.size);
            continue;
        }
        if (Number(header.recordID) >= startRecordId) {
            yield {
                recordID: Number(header.recordID),
                timestamp: filetimeToUnixtime(header.fileTime),
                event: mapToObject(event),
            };
            count++;
        }
        if (count > 1024 * 10) {
            break;
        }
        ctx.setOffset(startOfRecord + header.size);
    }
}
// --- Public API (Buffer-based, sync) ---
/** Get all valid chunks in the file. */
export function getChunks(data) {
    const header = validateFileHeader(data);
    const result = [];
    let index = 0;
    for (let offset = header.headerBlockSize; offset + EVTX_CHUNK_SIZE <= data.length; offset += EVTX_CHUNK_SIZE) {
        const chunk = validateChunk(data.subarray(offset, offset + EVTX_CHUNK_SIZE));
        if (!chunk) {
            index++;
            continue;
        }
        result.push({ index, offset, header: chunk.header });
        index++;
    }
    return result;
}
/** Parse records from a specific chunk by index. */
export function* parseEvtxChunk(data, chunkIndex, startRecordId = 0) {
    const chunks = getChunks(data);
    const chunkInfo = chunks.find((c) => c.index === chunkIndex);
    if (!chunkInfo) {
        throw new Error(`Chunk index ${chunkIndex} not found (valid: ${chunks.map((c) => c.index).join(", ")})`);
    }
    const chunk = validateChunk(data.subarray(chunkInfo.offset, chunkInfo.offset + EVTX_CHUNK_SIZE));
    if (!chunk) {
        throw new Error(`Failed to read chunk #${chunkIndex}`);
    }
    yield* parseRecordsFromChunkBuf(chunk.buf, chunk.header, startRecordId);
}
/** Parse all records in the file. */
export function* parseEvtxFile(data) {
    const header = validateFileHeader(data);
    for (let offset = header.headerBlockSize; offset + EVTX_CHUNK_SIZE <= data.length; offset += EVTX_CHUNK_SIZE) {
        const chunk = validateChunk(data.subarray(offset, offset + EVTX_CHUNK_SIZE));
        if (!chunk) {
            continue;
        }
        yield* parseRecordsFromChunkBuf(chunk.buf, chunk.header, 0);
    }
}
// --- Public API (DataSource-based, async) ---
/** Get all valid chunks via DataSource (reads only chunk headers). */
export async function getChunksAsync(src) {
    const headerBuf = await src.readAt(0, EVTX_FILE_HEADER_SIZE);
    const header = validateFileHeader(headerBuf);
    const result = [];
    let index = 0;
    for (let offset = header.headerBlockSize; offset + EVTX_CHUNK_SIZE <= src.size; offset += EVTX_CHUNK_SIZE) {
        const buf = await src.readAt(offset, EVTX_CHUNK_HEADER_SIZE);
        const chunkHeader = parseChunkHeader(buf);
        if (chunkHeader.magic !== EVTX_CHUNK_HEADER_MAGIC ||
            chunkHeader.lastEventRecID === 0xffffffffffffffffn) {
            index++;
            continue;
        }
        result.push({ index, offset, header: chunkHeader });
        index++;
    }
    return result;
}
/** Parse records from a specific chunk by index via DataSource. */
export async function* parseEvtxChunkAsync(src, chunkIndex, startRecordId = 0) {
    const chunks = await getChunksAsync(src);
    const chunkInfo = chunks.find((c) => c.index === chunkIndex);
    if (!chunkInfo) {
        throw new Error(`Chunk index ${chunkIndex} not found (valid: ${chunks.map((c) => c.index).join(", ")})`);
    }
    const buf = await src.readAt(chunkInfo.offset, EVTX_CHUNK_SIZE);
    const chunk = validateChunk(buf);
    if (!chunk) {
        throw new Error(`Failed to read chunk #${chunkIndex}`);
    }
    yield* parseRecordsFromChunkBuf(chunk.buf, chunk.header, startRecordId);
}
/** Parse all records via DataSource. Reads one 64KB chunk at a time. */
export async function* parseEvtxFileAsync(src) {
    const headerBuf = await src.readAt(0, EVTX_FILE_HEADER_SIZE);
    const header = validateFileHeader(headerBuf);
    for (let offset = header.headerBlockSize; offset + EVTX_CHUNK_SIZE <= src.size; offset += EVTX_CHUNK_SIZE) {
        const buf = await src.readAt(offset, EVTX_CHUNK_SIZE);
        const chunk = validateChunk(buf);
        if (!chunk) {
            continue;
        }
        yield* parseRecordsFromChunkBuf(chunk.buf, chunk.header, 0);
    }
}
