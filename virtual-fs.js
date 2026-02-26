/**
 * Tnsyr Virtual Filesystem
 * In-memory Windows filesystem for PE execution
 */

class VirtualFS {
    constructor() {
        this.files = new Map();      // path (lowercase) -> Uint8Array
        this.handles = new Map();    // handle -> { path, position, mode }
        this.nextHandle = 0x100;
        this.currentDirectory = "C:\\Users\\User";
        this.init();
    }

    init() {
        // Create standard directory structure with empty markers
        this.mkdir('C:\\Windows');
        this.mkdir('C:\\Windows\\System32');
        this.mkdir('C:\\Windows\\System32\\drivers');
        this.mkdir('C:\\Windows\\Temp');
        this.mkdir('C:\\Temp');
        this.mkdir('C:\\Users');
        this.mkdir('C:\\Users\\User');
        this.mkdir('C:\\Users\\User\\Desktop');
        this.mkdir('C:\\Users\\User\\Documents');
        this.mkdir('C:\\Users\\User\\Downloads');
        this.mkdir('C:\\Program Files');
        this.mkdir('C:\\Program Files (x86)');

        // Dummy system files with realistic sizes
        this.writeFile('C:\\Windows\\System32\\kernel32.dll', new Uint8Array(1024*1024)); // 1MB
        this.writeFile('C:\\Windows\\System32\\ntdll.dll', new Uint8Array(512*1024)); // 512KB
        this.writeFile('C:\\Windows\\System32\\user32.dll', new Uint8Array(256*1024)); // 256KB
        this.writeFile('C:\\Temp\\test.txt', new TextEncoder().encode("Tnsyr Virtual FS\r\nTest file content.\r\n"));
        this.writeFile('C:\\Users\\User\\Desktop\\readme.txt', new TextEncoder().encode("Welcome to Tnsyr PE Emulator\r\n"));
    }

    _norm(path) {
        if (!path) return '';
        return path.toLowerCase().replace(/\//g, '\\').replace(/\\+/g, '\\');
    }

    mkdir(path) {
        const norm = this._norm(path);

        // Create parent directories if they don't exist
        const parts = norm.split('\\').filter(p => p);
        let current = '';
        for (let i = 0; i < parts.length; i++) {
            current += (i === 0 ? '' : '\\') + parts[i];
            if (!this.files.has(current)) {
                this.files.set(current, null); // null = directory marker
            }
        }
    }

    exists(path) {
        return this.files.has(this._norm(path));
    }

    isDirectory(path) {
        const data = this.files.get(this._norm(path));
        return data === null;
    }

    createFile(path, access, creationDisposition) {
        const normPath = this._norm(path);
        const exists = this.files.has(normPath) && this.files.get(normPath) !== null;
        
        // Creation dispositions
        const CREATE_NEW = 1;
        const CREATE_ALWAYS = 2;
        const OPEN_EXISTING = 3;
        const OPEN_ALWAYS = 4;
        const TRUNCATE_EXISTING = 5;

        if (creationDisposition === OPEN_EXISTING && !exists) return -1;
        if (creationDisposition === CREATE_NEW && exists) return -1;
        
        if (creationDisposition === CREATE_ALWAYS || creationDisposition === TRUNCATE_EXISTING) {
            this.files.set(normPath, new Uint8Array(0));
        } else if (creationDisposition === OPEN_ALWAYS && !exists) {
            this.files.set(normPath, new Uint8Array(0));
        } else if (!exists) {
            this.files.set(normPath, new Uint8Array(0));
        }

        const handle = this.nextHandle++;
        this.handles.set(handle, {
            path: normPath,
            position: 0,
            access: access
        });
        return handle;
    }

    readFile(handle, bytesToRead) {
        const h = this.handles.get(handle);
        if (!h) return null;

        const fileData = this.files.get(h.path);
        if (!fileData || fileData === null) return new Uint8Array(0);
        
        const end = Math.min(h.position + bytesToRead, fileData.length);
        const chunk = fileData.slice(h.position, end);
        h.position = end;
        return chunk;
    }

    writeFile(handleOrPath, data) {
        if (typeof handleOrPath === 'string') {
            const norm = this._norm(handleOrPath);
            if (!(data instanceof Uint8Array)) {
                data = new TextEncoder().encode(data);
            }
            this.files.set(norm, data);
            return data.length;
        }

        const h = this.handles.get(handleOrPath);
        if (!h) return 0;

        let fileData = this.files.get(h.path) || new Uint8Array(0);
        if (fileData === null) fileData = new Uint8Array(0);
        
        const newSize = Math.max(fileData.length, h.position + data.length);
        const newBuffer = new Uint8Array(newSize);
        newBuffer.set(fileData);
        newBuffer.set(data, h.position);
        
        this.files.set(h.path, newBuffer);
        h.position += data.length;
        return data.length;
    }

    seek(handle, distance, method) {
        const h = this.handles.get(handle);
        if (!h) return -1;
        
        const fileData = this.files.get(h.path);
        const fileSize = (fileData && fileData !== null) ? fileData.length : 0;
        
        // FILE_BEGIN (0), FILE_CURRENT (1), FILE_END (2)
        if (method === 0) h.position = distance;
        else if (method === 1) h.position += distance;
        else if (method === 2) h.position = fileSize + distance;
        
        if (h.position < 0) h.position = 0;
        return h.position;
    }

    closeHandle(handle) {
        return this.handles.delete(handle);
    }
    
    getFileSize(handle) {
        const h = this.handles.get(handle);
        if (!h) return -1;
        const fileData = this.files.get(h.path);
        return (fileData && fileData !== null) ? fileData.length : 0;
    }

    getFileAttributes(path) {
        const norm = this._norm(path);
        if (!this.files.has(norm)) return -1; // INVALID_FILE_ATTRIBUTES
        
        const data = this.files.get(norm);
        if (data === null) return 0x10; // FILE_ATTRIBUTE_DIRECTORY
        return 0x80; // FILE_ATTRIBUTE_NORMAL
    }

    deleteFile(path) {
        const norm = this._norm(path);
        if (!this.files.has(norm)) return false;
        if (this.files.get(norm) === null) return false; // Can't delete directory with DeleteFile
        this.files.delete(norm);
        return true;
    }

    // Directory enumeration
    findFiles(pattern) {
        const norm = this._norm(pattern);
        const dir = norm.substring(0, norm.lastIndexOf('\\')) || 'c:';
        const results = [];

        for (const [path, data] of this.files) {
            const startsWithDir = path.startsWith(dir + '\\');
            const afterDir = path.substring(dir.length + 1);
            const hasNoSubdir = !afterDir.includes('\\');

            if (startsWithDir && hasNoSubdir) {
                const name = path.substring(path.lastIndexOf('\\') + 1);
                results.push({
                    name: name,
                    isDir: data === null,
                    size: data ? data.length : 0
                });
            }
        }

        return results;
    }
}

// Export
if (typeof module !== 'undefined') module.exports = { VirtualFS };
if (typeof window !== 'undefined') window.VirtualFS = VirtualFS;
