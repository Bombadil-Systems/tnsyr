/**
 * Tnsyr Win32 GUI
 * Canvas-based Windows GUI emulation
 */

class Win32GUI {
    constructor(canvas) {
        this.canvas = canvas;
        this.ctx = canvas ? canvas.getContext('2d') : null;
        
        // Window management
        this.windows = new Map();      // HWND -> window info
        this.classes = new Map();      // ClassName -> WNDCLASS info
        this.dcs = new Map();          // HDC -> DC info
        this.gdiObjects = new Map();   // HGDIOBJ -> object info
        
        this.messageQueue = [];
        this.focusedWindow = 0;
        
        // Handle generators
        this.nextHwnd = 0x00010000;
        this.nextHdc = 0x00020000;
        this.nextGdiObj = 0x00030000;
        
        // Stock objects
        this.stockObjects = {
            0: { type: 'brush', color: '#FFFFFF' },  // WHITE_BRUSH
            1: { type: 'brush', color: '#C0C0C0' },  // LTGRAY_BRUSH
            2: { type: 'brush', color: '#808080' },  // GRAY_BRUSH
            3: { type: 'brush', color: '#404040' },  // DKGRAY_BRUSH
            4: { type: 'brush', color: '#000000' },  // BLACK_BRUSH
            5: { type: 'brush', color: null },       // NULL_BRUSH (hollow)
            6: { type: 'pen', color: '#FFFFFF' },    // WHITE_PEN
            7: { type: 'pen', color: '#000000' },    // BLACK_PEN
            8: { type: 'pen', color: null },         // NULL_PEN
            17: { type: 'font', name: 'System' },    // SYSTEM_FONT
        };
        
        if (canvas) this.initInputListeners();
    }

    initInputListeners() {
        // Track mouse state for proper click detection
        this.mouseDownHwnd = null;
        this.mouseDownPos = null;
        
        // Mouse events
        this.canvas.addEventListener('mousedown', (e) => {
            const pos = this.getCanvasPos(e);
            const hwnd = this.getWindowAt(pos.x, pos.y);
            this.focusedWindow = hwnd;
            this.mouseDownHwnd = hwnd;
            this.mouseDownPos = pos;
            this.postMessage(hwnd, 0x0201, 0x0001, this.makeLParam(pos.x, pos.y)); // WM_LBUTTONDOWN
        });
        
        this.canvas.addEventListener('mouseup', (e) => {
            const pos = this.getCanvasPos(e);
            const hwnd = this.getWindowAt(pos.x, pos.y);
            this.postMessage(hwnd, 0x0202, 0, this.makeLParam(pos.x, pos.y)); // WM_LBUTTONUP
            
            // Check if this is a button click (mousedown and mouseup on same control)
            if (hwnd && hwnd === this.mouseDownHwnd) {
                const win = this.windows.get(hwnd);
                if (win && win.parent) {
                    const className = (win.className || '').toUpperCase();
                    if (className === 'BUTTON') {
                        // Send WM_COMMAND to parent window
                        // wParam: HIWORD = notification code (BN_CLICKED = 0), LOWORD = control ID
                        // lParam: control handle
                        const controlId = win.controlId || (hwnd & 0xFFFF);  // Use low word of hwnd as ID if not set
                        const wParam = (0 << 16) | controlId;  // BN_CLICKED = 0

                        // Post WM_COMMAND to parent
                        this.postMessage(win.parent, 0x0111, wParam, hwnd); // WM_COMMAND
                    }
                }
            }
            
            this.mouseDownHwnd = null;
            this.mouseDownPos = null;
        });
        
        this.canvas.addEventListener('mousemove', (e) => {
            const pos = this.getCanvasPos(e);
            const hwnd = this.getWindowAt(pos.x, pos.y);
            this.postMessage(hwnd, 0x0200, 0, this.makeLParam(pos.x, pos.y)); // WM_MOUSEMOVE
        });
        
        this.canvas.addEventListener('contextmenu', (e) => {
            e.preventDefault();
            const pos = this.getCanvasPos(e);
            const hwnd = this.getWindowAt(pos.x, pos.y);
            this.postMessage(hwnd, 0x0204, 0x0002, this.makeLParam(pos.x, pos.y)); // WM_RBUTTONDOWN
        });

        // Keyboard events
        window.addEventListener('keydown', (e) => {
            if (this.focusedWindow) {
                this.postMessage(this.focusedWindow, 0x0100, e.keyCode, 0); // WM_KEYDOWN
                if (e.key.length === 1) {
                    this.postMessage(this.focusedWindow, 0x0102, e.key.charCodeAt(0), 0); // WM_CHAR
                }
            }
        });
        
        window.addEventListener('keyup', (e) => {
            if (this.focusedWindow) {
                this.postMessage(this.focusedWindow, 0x0101, e.keyCode, 0); // WM_KEYUP
            }
        });
    }

    getCanvasPos(e) {
        const rect = this.canvas.getBoundingClientRect();
        return {
            x: Math.floor(e.clientX - rect.left),
            y: Math.floor(e.clientY - rect.top)
        };
    }

    makeLParam(x, y) {
        return ((y & 0xFFFF) << 16) | (x & 0xFFFF);
    }

    // Message queue
    postMessage(hwnd, msg, wParam, lParam) {
        this.messageQueue.push({
            hwnd: hwnd,
            message: msg,
            wParam: wParam,
            lParam: lParam,
            time: Date.now(),
            pt: { x: 0, y: 0 }
        });
    }

    getMessage() {
        return this.messageQueue.shift() || null;
    }

    peekMessage() {
        return this.messageQueue.length > 0 ? this.messageQueue[0] : null;
    }

    // Window class registration
    registerClass(className, wndProc, style = 0, hbrBackground = 0) {
        this.classes.set(className.toLowerCase(), {
            className: className,
            wndProc: wndProc,
            style: style,
            hbrBackground: hbrBackground
        });
        return 0xC000 + this.classes.size; // Return atom
    }

    // Window creation
    createWindow(className, windowName, style, x, y, width, height, parent = 0, menu = 0, instance = 0) {
        const hwnd = this.nextHwnd++;
        const cls = this.classes.get(className.toLowerCase());
        
        // Handle CW_USEDEFAULT (0x80000000)
        if (x === 0x80000000 || x > 0x7FFFFFFF) x = 100;
        if (y === 0x80000000 || y > 0x7FFFFFFF) y = 100;
        if (width === 0x80000000 || width > 0x7FFFFFFF) width = 640;
        if (height === 0x80000000 || height > 0x7FFFFFFF) height = 480;

        // For child windows (WS_CHILD = 0x40000000), menu parameter is the control ID
        const isChild = (style & 0x40000000) !== 0;
        const controlId = isChild ? menu : 0;

        const win = {
            hwnd: hwnd,
            className: className,
            text: windowName || '',
            style: style,
            x: x, y: y,
            width: width, height: height,
            clientX: x + 8,  // Approximate client area offset
            clientY: y + 30,
            clientWidth: width - 16,
            clientHeight: height - 38,
            parent: parent,
            visible: false,
            wndProc: cls ? cls.wndProc : 0,
            hbrBackground: cls ? cls.hbrBackground : 0,
            controlId: controlId  // Store control ID for WM_COMMAND
        };
        
        this.windows.set(hwnd, win);
        
        // Post WM_CREATE
        this.postMessage(hwnd, 0x0001, 0, 0);
        
        // If WS_VISIBLE (0x10000000)
        if (style & 0x10000000) {
            win.visible = true;
            this.postMessage(hwnd, 0x0018, 1, 0); // WM_SHOWWINDOW
        }
        
        return hwnd;
    }

    showWindow(hwnd, cmdShow) {
        const win = this.windows.get(hwnd);
        if (!win) return false;
        
        win.visible = (cmdShow !== 0); // SW_HIDE = 0
        if (win.visible) {
            this.postMessage(hwnd, 0x0018, 1, 0); // WM_SHOWWINDOW
            this.postMessage(hwnd, 0x0005, 0, this.makeLParam(win.clientWidth, win.clientHeight)); // WM_SIZE
            this.invalidateRect(hwnd, null, true);
        }
        return true;
    }

    updateWindow(hwnd) {
        const win = this.windows.get(hwnd);
        if (win && win.visible) {
            this.postMessage(hwnd, 0x000F, 0, 0); // WM_PAINT
        }
        return true;
    }

    invalidateRect(hwnd, rect, erase) {
        // Queue a paint message
        this.postMessage(hwnd, 0x000F, 0, 0); // WM_PAINT
        return true;
    }

    getWindowAt(x, y) {
        // Iterate in reverse Z-order (topmost first)
        for (const [hwnd, win] of Array.from(this.windows).reverse()) {
            if (win.visible &&
                x >= win.x && x < win.x + win.width &&
                y >= win.y && y < win.y + win.height) {
                return hwnd;
            }
        }
        return 0;
    }

    // Device Context
    getDC(hwnd) {
        const hdc = this.nextHdc++;
        const win = hwnd ? this.windows.get(hwnd) : null;
        
        this.dcs.set(hdc, {
            hwnd: hwnd,
            window: win,
            textColor: '#000000',
            bkColor: '#FFFFFF',
            bkMode: 2, // OPAQUE
            penColor: '#000000',
            brushColor: '#FFFFFF',
            font: '16px Segoe UI, Arial, sans-serif',
            penWidth: 1,
            x: 0, y: 0  // Current position for LineTo etc
        });
        
        return hdc;
    }

    beginPaint(hwnd) {
        const hdc = this.getDC(hwnd);
        const win = this.windows.get(hwnd);
        
        // Clear background if needed
        if (win && this.ctx) {
            const bgColor = win.hbrBackground ? this.getBrushColor(win.hbrBackground) : '#C0C0C0';
            if (bgColor) {
                this.ctx.fillStyle = bgColor;
                this.ctx.fillRect(win.clientX, win.clientY, win.clientWidth, win.clientHeight);
            }
        }
        
        return hdc;
    }

    endPaint(hwnd, hdc) {
        this.releaseDC(hwnd, hdc);
        return true;
    }

    releaseDC(hwnd, hdc) {
        this.dcs.delete(hdc);
        return 1;
    }

    getBrushColor(hbrush) {
        if (hbrush < 20 && this.stockObjects[hbrush]) {
            return this.stockObjects[hbrush].color;
        }
        const obj = this.gdiObjects.get(hbrush);
        return obj ? obj.color : '#FFFFFF';
    }

    // GDI Object management
    getStockObject(index) {
        return index; // Stock objects use their index as handle
    }

    createSolidBrush(color) {
        const handle = this.nextGdiObj++;
        this.gdiObjects.set(handle, {
            type: 'brush',
            color: this.colorRefToCSS(color)
        });
        return handle;
    }

    createPen(style, width, color) {
        const handle = this.nextGdiObj++;
        this.gdiObjects.set(handle, {
            type: 'pen',
            style: style,
            width: width,
            color: this.colorRefToCSS(color)
        });
        return handle;
    }

    selectObject(hdc, hObj) {
        const dc = this.dcs.get(hdc);
        if (!dc) return 0;
        
        let obj = this.stockObjects[hObj] || this.gdiObjects.get(hObj);
        if (!obj) return 0;
        
        let oldObj = 0;
        if (obj.type === 'brush') {
            oldObj = dc.currentBrush || 0;  // Return handle, not color
            dc.currentBrush = hObj;
            dc.brushColor = obj.color;
        } else if (obj.type === 'pen') {
            oldObj = dc.currentPen || 7;    // Default BLACK_PEN
            dc.currentPen = hObj;
            dc.penColor = obj.color;
            dc.penWidth = obj.width || 1;
        } else if (obj.type === 'font') {
            oldObj = dc.currentFont || 17;  // Default SYSTEM_FONT
            dc.currentFont = hObj;
        }
        
        return oldObj;
    }

    deleteObject(hObj) {
        return this.gdiObjects.delete(hObj);
    }

    colorRefToCSS(colorRef) {
        // COLORREF is 0x00BBGGRR
        const r = colorRef & 0xFF;
        const g = (colorRef >> 8) & 0xFF;
        const b = (colorRef >> 16) & 0xFF;
        return `rgb(${r},${g},${b})`;
    }

    // Drawing functions
    setPixel(hdc, x, y, color) {
        const dc = this.dcs.get(hdc);
        if (!dc || !this.ctx) return 0;
        
        const win = dc.window;
        const absX = (win ? win.clientX : 0) + x;
        const absY = (win ? win.clientY : 0) + y;
        
        this.ctx.fillStyle = this.colorRefToCSS(color);
        this.ctx.fillRect(absX, absY, 1, 1);
        return color;
    }

    moveTo(hdc, x, y) {
        const dc = this.dcs.get(hdc);
        if (dc) { dc.x = x; dc.y = y; }
        return true;
    }

    lineTo(hdc, x, y) {
        const dc = this.dcs.get(hdc);
        if (!dc || !this.ctx) return false;
        
        const win = dc.window;
        const offX = win ? win.clientX : 0;
        const offY = win ? win.clientY : 0;
        
        this.ctx.beginPath();
        this.ctx.strokeStyle = dc.penColor || '#000000';
        this.ctx.lineWidth = dc.penWidth || 1;
        this.ctx.moveTo(offX + dc.x, offY + dc.y);
        this.ctx.lineTo(offX + x, offY + y);
        this.ctx.stroke();
        
        dc.x = x;
        dc.y = y;
        return true;
    }

    rectangle(hdc, left, top, right, bottom) {
        const dc = this.dcs.get(hdc);
        if (!dc || !this.ctx) return false;

        const win = dc.window;
        const absX = (win ? win.clientX : 0) + left;
        const absY = (win ? win.clientY : 0) + top;
        const w = right - left;
        const h = bottom - top;

        if (dc.brushColor) {
            this.ctx.fillStyle = dc.brushColor;
            this.ctx.fillRect(absX, absY, w, h);
        }
        
        if (dc.penColor) {
            this.ctx.strokeStyle = dc.penColor;
            this.ctx.lineWidth = dc.penWidth || 1;
            this.ctx.strokeRect(absX, absY, w, h);
        }
        return true;
    }

    ellipse(hdc, left, top, right, bottom) {
        const dc = this.dcs.get(hdc);
        if (!dc || !this.ctx) return false;

        const win = dc.window;
        const absX = (win ? win.clientX : 0) + left;
        const absY = (win ? win.clientY : 0) + top;
        const w = right - left;
        const h = bottom - top;
        
        const cx = absX + w / 2;
        const cy = absY + h / 2;
        const rx = w / 2;
        const ry = h / 2;

        this.ctx.beginPath();
        this.ctx.ellipse(cx, cy, rx, ry, 0, 0, 2 * Math.PI);
        
        if (dc.brushColor) {
            this.ctx.fillStyle = dc.brushColor;
            this.ctx.fill();
        }
        if (dc.penColor) {
            this.ctx.strokeStyle = dc.penColor;
            this.ctx.stroke();
        }
        return true;
    }

    fillRect(hdc, left, top, right, bottom, hBrush) {
        const dc = this.dcs.get(hdc);
        if (!dc || !this.ctx) return false;

        const win = dc.window;
        const absX = (win ? win.clientX : 0) + left;
        const absY = (win ? win.clientY : 0) + top;
        
        const color = this.getBrushColor(hBrush);
        if (color) {
            this.ctx.fillStyle = color;
            this.ctx.fillRect(absX, absY, right - left, bottom - top);
        }
        return true;
    }

    textOut(hdc, x, y, text) {
        const dc = this.dcs.get(hdc);
        if (!dc || !this.ctx) return false;

        const win = dc.window;
        const absX = (win ? win.clientX : 0) + x;
        const absY = (win ? win.clientY : 0) + y;

        // Background
        if (dc.bkMode === 2) { // OPAQUE
            this.ctx.fillStyle = dc.bkColor;
            const metrics = this.ctx.measureText(text);
            this.ctx.fillRect(absX, absY - 14, metrics.width, 18);
        }

        this.ctx.fillStyle = dc.textColor;
        this.ctx.font = dc.font || '16px Segoe UI';
        this.ctx.fillText(text, absX, absY);
        return true;
    }

    setTextColor(hdc, color) {
        const dc = this.dcs.get(hdc);
        if (dc) {
            const old = dc.textColorRef || 0;  // Return COLORREF number, not CSS string
            dc.textColorRef = color;
            dc.textColor = this.colorRefToCSS(color);
            return old;
        }
        return 0;
    }

    setBkColor(hdc, color) {
        const dc = this.dcs.get(hdc);
        if (dc) {
            const old = dc.bkColorRef || 0xFFFFFF;  // Return COLORREF number
            dc.bkColorRef = color;
            dc.bkColor = this.colorRefToCSS(color);
            return old;
        }
        return 0;
    }

    setBkMode(hdc, mode) {
        const dc = this.dcs.get(hdc);
        if (dc) {
            const old = dc.bkMode;
            dc.bkMode = mode;
            return old;
        }
        return 0;
    }

    // Window information
    getClientRect(hwnd) {
        const win = this.windows.get(hwnd);
        if (!win) return null;
        return { left: 0, top: 0, right: win.clientWidth, bottom: win.clientHeight };
    }

    getWindowRect(hwnd) {
        const win = this.windows.get(hwnd);
        if (!win) return null;
        return { left: win.x, top: win.y, right: win.x + win.width, bottom: win.y + win.height };
    }

    setWindowText(hwnd, text) {
        const win = this.windows.get(hwnd);
        if (win) win.text = text;
        return true;
    }

    getWindowText(hwnd) {
        const win = this.windows.get(hwnd);
        return win ? win.text : '';
    }

    // Default window procedure behavior
    defWindowProc(hwnd, msg, wParam, lParam) {
        switch (msg) {
            case 0x0010: // WM_CLOSE
                this.postMessage(hwnd, 0x0002, 0, 0); // WM_DESTROY
                return 0;
            case 0x0002: // WM_DESTROY
                this.postMessage(0, 0x0012, 0, 0); // WM_QUIT
                return 0;
            case 0x000F: // WM_PAINT
                return 0;
            default:
                return 0;
        }
    }

    // Render all visible windows
    render() {
        if (!this.ctx) return;
        
        // Clear canvas
        this.ctx.fillStyle = '#008080'; // Classic Windows teal desktop
        this.ctx.fillRect(0, 0, this.canvas.width, this.canvas.height);
        
        // Draw windows in Z-order (parents first, then children)
        for (const [hwnd, win] of this.windows) {
            if (!win.visible) continue;
            
            // Get actual screen position (child windows are relative to parent)
            let screenX = win.x;
            let screenY = win.y;
            if (win.parent && this.windows.has(win.parent)) {
                const parent = this.windows.get(win.parent);
                screenX = parent.clientX + win.x;
                screenY = parent.clientY + win.y;
            }
            
            const className = (win.className || '').toUpperCase();
            
            if (!win.parent) {
                // Top-level window with frame
                // Window frame
                this.ctx.fillStyle = '#C0C0C0';
                this.ctx.fillRect(screenX, screenY, win.width, win.height);
                
                // 3D border effect
                this.ctx.strokeStyle = '#FFFFFF';
                this.ctx.beginPath();
                this.ctx.moveTo(screenX, screenY + win.height);
                this.ctx.lineTo(screenX, screenY);
                this.ctx.lineTo(screenX + win.width, screenY);
                this.ctx.stroke();
                
                this.ctx.strokeStyle = '#808080';
                this.ctx.beginPath();
                this.ctx.moveTo(screenX + win.width, screenY);
                this.ctx.lineTo(screenX + win.width, screenY + win.height);
                this.ctx.lineTo(screenX, screenY + win.height);
                this.ctx.stroke();
                
                // Title bar
                this.ctx.fillStyle = '#000080';
                this.ctx.fillRect(screenX + 3, screenY + 3, win.width - 6, 20);
                
                // Title text
                this.ctx.fillStyle = '#FFFFFF';
                this.ctx.font = 'bold 12px Segoe UI';
                this.ctx.fillText(win.text, screenX + 6, screenY + 17);
                
            } else if (className === 'BUTTON') {
                // Button control
                this.ctx.fillStyle = '#C0C0C0';
                this.ctx.fillRect(screenX, screenY, win.width, win.height);
                
                // 3D raised border
                this.ctx.strokeStyle = '#FFFFFF';
                this.ctx.beginPath();
                this.ctx.moveTo(screenX, screenY + win.height - 1);
                this.ctx.lineTo(screenX, screenY);
                this.ctx.lineTo(screenX + win.width - 1, screenY);
                this.ctx.stroke();
                
                this.ctx.strokeStyle = '#404040';
                this.ctx.beginPath();
                this.ctx.moveTo(screenX + win.width - 1, screenY);
                this.ctx.lineTo(screenX + win.width - 1, screenY + win.height - 1);
                this.ctx.lineTo(screenX, screenY + win.height - 1);
                this.ctx.stroke();
                
                // Button text
                this.ctx.fillStyle = '#000000';
                this.ctx.font = '14px Segoe UI';
                this.ctx.textAlign = 'center';
                this.ctx.textBaseline = 'middle';
                this.ctx.fillText(win.text, screenX + win.width / 2, screenY + win.height / 2);
                this.ctx.textAlign = 'left';
                this.ctx.textBaseline = 'alphabetic';
                
            } else if (className === 'STATIC') {
                // Static text/display control
                this.ctx.fillStyle = '#FFFFFF';
                this.ctx.fillRect(screenX, screenY, win.width, win.height);
                
                // Sunken border
                this.ctx.strokeStyle = '#808080';
                this.ctx.beginPath();
                this.ctx.moveTo(screenX, screenY + win.height - 1);
                this.ctx.lineTo(screenX, screenY);
                this.ctx.lineTo(screenX + win.width - 1, screenY);
                this.ctx.stroke();
                
                this.ctx.strokeStyle = '#FFFFFF';
                this.ctx.beginPath();
                this.ctx.moveTo(screenX + win.width - 1, screenY);
                this.ctx.lineTo(screenX + win.width - 1, screenY + win.height - 1);
                this.ctx.lineTo(screenX, screenY + win.height - 1);
                this.ctx.stroke();
                
                // Text (right aligned for calculator display)
                this.ctx.fillStyle = '#000000';
                this.ctx.font = '18px Consolas, monospace';
                this.ctx.textAlign = 'right';
                this.ctx.textBaseline = 'middle';
                this.ctx.fillText(win.text, screenX + win.width - 6, screenY + win.height / 2);
                this.ctx.textAlign = 'left';
                this.ctx.textBaseline = 'alphabetic';
                
            } else {
                // Generic child window
                this.ctx.fillStyle = '#C0C0C0';
                this.ctx.fillRect(screenX, screenY, win.width, win.height);
                this.ctx.fillStyle = '#000000';
                this.ctx.font = '12px Segoe UI';
                this.ctx.fillText(win.text, screenX + 4, screenY + 14);
            }
        }
    }
}

// Export
if (typeof module !== 'undefined') module.exports = { Win32GUI };
if (typeof window !== 'undefined') window.Win32GUI = Win32GUI;
