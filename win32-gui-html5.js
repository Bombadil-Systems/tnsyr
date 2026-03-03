/**
 * Tnsyr Win32 GUI - HTML5 Backend
 * Maps Windows GUI primitives to native HTML elements
 * 
 * Architecture:
 * - Each HWND maps to a DOM element
 * - Window classes map to element factories
 * - Messages are posted to a queue and dispatched to WndProcs
 * - GDI operations work on per-window canvas layers
 */

class Win32GUI_HTML5 {
    constructor(container) {
        // Container element (replaces canvas)
        this.container = container || document.body;
        this.container.classList.add('tnsyr-desktop');
        
        // Inject base styles
        this._injectStyles();
        
        // Window management
        this.windows = new Map();      // HWND -> WindowInfo
        this.elements = new Map();     // HWND -> DOM Element
        this.classes = new Map();      // ClassName -> WNDCLASS info
        this.dcs = new Map();          // HDC -> DC info
        this.gdiObjects = new Map();   // HGDIOBJ -> object info
        
        // Handle generators
        this.nextHwnd = 0x00010000;
        this.nextHdc = 0x00020000;
        this.nextGdiObj = 0x00030000;
        
        // Message queue
        this.messageQueue = [];
        this.focusedWindow = 0;
        this.capturedWindow = 0;
        this.activeWindow = 0;
        
        // Z-order management
        this.topZIndex = 1000;
        
        // Timers
        this.timers = new Map();
        this.nextTimerId = 1;
        
        // Fonts
        this.fonts = new Map();
        this.nextFontId = 0x00050000;
        
        // Stock objects
        this.stockObjects = {
            0: { type: 'brush', color: '#FFFFFF' },
            1: { type: 'brush', color: '#C0C0C0' },
            2: { type: 'brush', color: '#808080' },
            3: { type: 'brush', color: '#404040' },
            4: { type: 'brush', color: '#000000' },
            5: { type: 'brush', color: null },
            6: { type: 'pen', color: '#FFFFFF', width: 1 },
            7: { type: 'pen', color: '#000000', width: 1 },
            8: { type: 'pen', color: null, width: 0 },
            17: { type: 'font', family: 'Segoe UI', size: 12 },
        };
        
        // System metrics
        this.systemMetrics = {
            0: 1920, 1: 1080, 2: 20, 3: 20, 4: 30, 5: 1, 6: 1,
            7: 4, 8: 4, 32: 4, 33: 4, 28: 20, 29: 20, 30: 16, 31: 16
        };
        
        this._registerBuiltinClasses();
        this._setupGlobalEvents();
    }

    _injectStyles() {
        if (document.getElementById('tnsyr-styles')) return;
        
        const style = document.createElement('style');
        style.id = 'tnsyr-styles';
        style.textContent = `
            .tnsyr-desktop {
                position: relative;
                width: 100%;
                height: 100%;
                min-height: 400px;
                background: #008080;
                overflow: hidden;
                font-family: 'Segoe UI', Tahoma, Geneva, Verdana, sans-serif;
                user-select: none;
            }
            
            .tnsyr-window {
                position: absolute;
                background: #c0c0c0;
                border: 2px outset #dfdfdf;
                box-shadow: 2px 2px 8px rgba(0,0,0,0.3);
                display: flex;
                flex-direction: column;
            }
            
            .tnsyr-window.active {
                box-shadow: 2px 2px 12px rgba(0,0,0,0.5);
            }
            
            .tnsyr-titlebar {
                background: linear-gradient(to right, #000080, #1084d0);
                color: white;
                padding: 2px 4px;
                font-size: 12px;
                font-weight: bold;
                display: flex;
                align-items: center;
                cursor: default;
                min-height: 20px;
            }
            
            .tnsyr-window:not(.active) .tnsyr-titlebar {
                background: linear-gradient(to right, #808080, #a0a0a0);
            }
            
            .tnsyr-titlebar-text {
                flex: 1;
                overflow: hidden;
                text-overflow: ellipsis;
                white-space: nowrap;
                padding-left: 2px;
            }
            
            .tnsyr-titlebar-buttons { display: flex; gap: 2px; }
            
            .tnsyr-titlebar-btn {
                width: 16px;
                height: 14px;
                background: #c0c0c0;
                border: 1px outset #dfdfdf;
                font-size: 10px;
                font-weight: bold;
                display: flex;
                align-items: center;
                justify-content: center;
                cursor: pointer;
            }
            
            .tnsyr-titlebar-btn:active { border-style: inset; }
            
            .tnsyr-client {
                flex: 1;
                position: relative;
                overflow: hidden;
                background: #c0c0c0;
            }
            
            .tnsyr-button {
                position: absolute;
                background: #c0c0c0;
                border: 2px outset #dfdfdf;
                font-family: 'Segoe UI', Tahoma, sans-serif;
                font-size: 12px;
                cursor: pointer;
                display: flex;
                align-items: center;
                justify-content: center;
                box-sizing: border-box;
            }
            
            .tnsyr-button:active, .tnsyr-button.pressed {
                border-style: inset;
                padding-top: 1px;
                padding-left: 1px;
            }
            
            .tnsyr-button:focus {
                outline: 1px dotted #000;
                outline-offset: -4px;
            }
            
            .tnsyr-button.default { border-width: 3px; }
            .tnsyr-button:disabled { color: #808080; cursor: default; }
            
            .tnsyr-checkbox, .tnsyr-radio {
                position: absolute;
                display: flex;
                align-items: center;
                gap: 4px;
                font-size: 12px;
                cursor: pointer;
            }
            
            .tnsyr-checkbox-box, .tnsyr-radio-circle {
                width: 13px;
                height: 13px;
                background: white;
                border: 1px inset #808080;
                display: flex;
                align-items: center;
                justify-content: center;
            }
            
            .tnsyr-radio-circle { border-radius: 50%; }
            .tnsyr-checkbox.checked .tnsyr-checkbox-box::after { content: '✓'; font-size: 11px; }
            .tnsyr-radio.checked .tnsyr-radio-circle::after {
                content: '';
                width: 6px;
                height: 6px;
                background: black;
                border-radius: 50%;
            }
            
            .tnsyr-static {
                position: absolute;
                font-size: 12px;
                display: flex;
                align-items: center;
                overflow: hidden;
            }
            
            .tnsyr-static.center { justify-content: center; }
            .tnsyr-static.right { justify-content: flex-end; }
            .tnsyr-static.sunken {
                background: white;
                border: 1px inset #808080;
                padding: 2px 4px;
            }
            
            .tnsyr-edit {
                position: absolute;
                background: white;
                border: 2px inset #808080;
                font-family: 'Segoe UI', Tahoma, sans-serif;
                font-size: 12px;
                padding: 2px 4px;
                box-sizing: border-box;
                outline: none;
                user-select: text;
                -webkit-user-select: text;
                cursor: text;
            }
            
            .tnsyr-edit:focus { border-color: #0078d4; }
            .tnsyr-edit.multiline { resize: none; overflow: auto; }
            .tnsyr-edit.readonly { background: #f0f0f0; }
            .tnsyr-edit.number { text-align: right; }
            
            .tnsyr-client { user-select: auto; -webkit-user-select: auto; }
            
            .tnsyr-button { cursor: pointer; user-select: none; }
            
            .tnsyr-listbox {
                position: absolute;
                background: white;
                border: 2px inset #808080;
                overflow-y: auto;
                box-sizing: border-box;
            }
            
            .tnsyr-listbox-item {
                padding: 1px 4px;
                cursor: pointer;
                white-space: nowrap;
            }
            
            .tnsyr-listbox-item:hover { background: #e0e0e0; }
            .tnsyr-listbox-item.selected { background: #0078d4; color: white; }
            
            .tnsyr-combobox {
                position: absolute;
                display: flex;
                box-sizing: border-box;
            }
            
            .tnsyr-combobox-input {
                flex: 1;
                background: white;
                border: 2px inset #808080;
                border-right: none;
                font-size: 12px;
                padding: 2px 4px;
                outline: none;
                min-width: 0;
            }
            
            .tnsyr-combobox-button {
                width: 18px;
                background: #c0c0c0;
                border: 2px outset #dfdfdf;
                display: flex;
                align-items: center;
                justify-content: center;
                cursor: pointer;
            }
            
            .tnsyr-combobox-button::after { content: '▼'; font-size: 8px; }
            
            .tnsyr-combobox-dropdown {
                position: absolute;
                top: 100%;
                left: 0;
                right: 0;
                background: white;
                border: 1px solid #808080;
                max-height: 150px;
                overflow-y: auto;
                z-index: 10000;
                display: none;
            }
            
            .tnsyr-combobox.open .tnsyr-combobox-dropdown { display: block; }
            
            .tnsyr-combobox-item { padding: 2px 4px; cursor: pointer; }
            .tnsyr-combobox-item:hover { background: #0078d4; color: white; }
            
            .tnsyr-progress {
                position: absolute;
                background: white;
                border: 2px inset #808080;
                box-sizing: border-box;
            }
            
            .tnsyr-progress-bar {
                height: 100%;
                background: #000080;
                transition: width 0.1s;
            }
            
            .tnsyr-groupbox {
                position: absolute;
                border: 1px solid #808080;
                padding-top: 8px;
            }
            
            .tnsyr-groupbox-label {
                position: absolute;
                top: -8px;
                left: 8px;
                background: #c0c0c0;
                padding: 0 4px;
                font-size: 12px;
            }
            
            .tnsyr-scrollbar {
                position: absolute;
                background: #c0c0c0;
            }
            
            .tnsyr-scrollbar.vertical { width: 16px; right: 0; top: 0; bottom: 0; }
            .tnsyr-scrollbar.horizontal { height: 16px; left: 0; right: 0; bottom: 0; }
            
            .tnsyr-gdi-canvas {
                position: absolute;
                top: 0;
                left: 0;
                pointer-events: none;
            }
            
            .tnsyr-contextmenu {
                position: fixed;
                background: #c0c0c0;
                border: 2px outset #dfdfdf;
                min-width: 120px;
                z-index: 100000;
                padding: 2px 0;
            }
            
            .tnsyr-contextmenu-item {
                padding: 4px 20px;
                cursor: pointer;
                white-space: nowrap;
            }
            
            .tnsyr-contextmenu-item:hover { background: #000080; color: white; }
            .tnsyr-contextmenu-separator { height: 1px; background: #808080; margin: 4px 2px; }
        `;
        document.head.appendChild(style);
    }

    _registerBuiltinClasses() {
        const builtins = [
            'button', 'static', 'edit', 'listbox', 'combobox', 'scrollbar',
            'systreeview32', 'syslistview32', 'systabcontrol32',
            'msctls_progress32', 'msctls_trackbar32', 'msctls_updown32'
        ];
        
        for (const cls of builtins) {
            this.classes.set(cls, { className: cls, wndProc: null, builtIn: true });
        }
    }

    _setupGlobalEvents() {
        document.addEventListener('keydown', (e) => {
            if (this.focusedWindow) {
                const vk = this._keyToVK(e);
                this.postMessage(this.focusedWindow, 0x0100, vk, 0);
                if (e.key.length === 1 && !e.ctrlKey && !e.altKey) {
                    this.postMessage(this.focusedWindow, 0x0102, e.key.charCodeAt(0), 0);
                }
            }
        });
        
        document.addEventListener('keyup', (e) => {
            if (this.focusedWindow) {
                this.postMessage(this.focusedWindow, 0x0101, this._keyToVK(e), 0);
            }
        });
        
        document.addEventListener('mouseup', () => {
            if (this.capturedWindow) this.releaseCapture();
        });
        
        this.container.addEventListener('contextmenu', (e) => e.preventDefault());
    }

    _keyToVK(e) {
        const map = {
            'Backspace': 0x08, 'Tab': 0x09, 'Enter': 0x0D, 'Escape': 0x1B,
            'Space': 0x20, 'ArrowLeft': 0x25, 'ArrowUp': 0x26, 'ArrowRight': 0x27, 'ArrowDown': 0x28,
            'Delete': 0x2E, 'F1': 0x70, 'F2': 0x71, 'F3': 0x72, 'F4': 0x73
        };
        return map[e.key] || (e.key.length === 1 ? e.key.toUpperCase().charCodeAt(0) : e.keyCode);
    }

    // ==================== Window Class Registration ====================
    
    registerClass(className, wndProc, style = 0, hbrBackground = 0) {
        this.classes.set(className.toLowerCase(), {
            className, wndProc, style, hbrBackground, builtIn: false
        });
        return 0xC000 + this.classes.size;
    }

    // ==================== Window Creation ====================
    
    createWindow(className, windowName, style, x, y, width, height, parent = 0, menu = 0, instance = 0, lpParam = 0) {
        const hwnd = this.nextHwnd++;
        const classKey = className.toLowerCase();
        const cls = this.classes.get(classKey);
        
        // Handle CW_USEDEFAULT
        if (x === 0x80000000 || x > 0x7FFFFFFF) x = 100;
        if (y === 0x80000000 || y > 0x7FFFFFFF) y = 100;
        if (width === 0x80000000 || width > 0x7FFFFFFF) width = 640;
        if (height === 0x80000000 || height > 0x7FFFFFFF) height = 480;
        
        const WS_CHILD = 0x40000000;
        const WS_VISIBLE = 0x10000000;
        const WS_DISABLED = 0x08000000;
        
        const isChild = (style & WS_CHILD) !== 0;
        const controlId = isChild ? menu : 0;
        
        // Create element
        let element;
        let controlType = null;
        
        if (cls && cls.builtIn) {
            element = this._createBuiltinControl(classKey, hwnd, windowName, style, width, height);
            controlType = classKey;
        } else if (isChild) {
            element = document.createElement('div');
            element.className = 'tnsyr-child';
        } else {
            element = this._createTopLevelWindow(hwnd, windowName, style);
        }
        
        // Position and size
        element.style.left = x + 'px';
        element.style.top = y + 'px';
        element.style.width = width + 'px';
        element.style.height = height + 'px';
        
        // Store window info
        const winInfo = {
            hwnd, className, text: windowName || '', style, exStyle: 0,
            x, y, width, height, parent, controlId,
            visible: false, enabled: !(style & WS_DISABLED),
            wndProc: cls ? cls.wndProc : 0,
            userData: 0, controlType, children: [], controlData: {}
        };
        
        this.windows.set(hwnd, winInfo);
        this.elements.set(hwnd, element);
        element.dataset.hwnd = hwnd;
        
        // Add to parent
        if (parent && this.elements.has(parent)) {
            const parentEl = this.elements.get(parent);
            const parentInfo = this.windows.get(parent);
            const clientArea = parentEl.querySelector('.tnsyr-client') || parentEl;
            clientArea.appendChild(element);
            if (parentInfo) parentInfo.children.push(hwnd);
        } else if (!isChild) {
            this.container.appendChild(element);
        }
        
        // Setup events
        this._setupWindowEvents(hwnd, element, winInfo);
        
        // Send WM_CREATE
        this.postMessage(hwnd, 0x0001, 0, lpParam);

        // Show if WS_VISIBLE
        if (style & WS_VISIBLE) this.showWindow(hwnd, 1);

        return hwnd;
    }

    _createTopLevelWindow(hwnd, title, style) {
        const WS_CAPTION = 0x00C00000;
        const WS_SYSMENU = 0x00080000;
        const WS_MINIMIZEBOX = 0x00020000;
        const WS_MAXIMIZEBOX = 0x00010000;
        
        const win = document.createElement('div');
        win.className = 'tnsyr-window';
        
        if (style & WS_CAPTION) {
            const titleBar = document.createElement('div');
            titleBar.className = 'tnsyr-titlebar';
            
            const titleText = document.createElement('span');
            titleText.className = 'tnsyr-titlebar-text';
            titleText.textContent = title || '';
            titleBar.appendChild(titleText);
            
            const buttons = document.createElement('div');
            buttons.className = 'tnsyr-titlebar-buttons';
            
            if (style & WS_MINIMIZEBOX) {
                const btn = document.createElement('div');
                btn.className = 'tnsyr-titlebar-btn';
                btn.innerHTML = '−';
                btn.onclick = (e) => { e.stopPropagation(); this.postMessage(hwnd, 0x0112, 0xF020, 0); };
                buttons.appendChild(btn);
            }
            
            if (style & WS_MAXIMIZEBOX) {
                const btn = document.createElement('div');
                btn.className = 'tnsyr-titlebar-btn';
                btn.innerHTML = '□';
                btn.onclick = (e) => { e.stopPropagation(); this.postMessage(hwnd, 0x0112, 0xF030, 0); };
                buttons.appendChild(btn);
            }
            
            if (style & WS_SYSMENU) {
                const btn = document.createElement('div');
                btn.className = 'tnsyr-titlebar-btn';
                btn.innerHTML = '×';
                btn.onclick = (e) => { e.stopPropagation(); this.postMessage(hwnd, 0x0010, 0, 0); };
                buttons.appendChild(btn);
            }
            
            titleBar.appendChild(buttons);
            win.appendChild(titleBar);
            
            this._setupDragging(hwnd, titleBar, win);
        }
        
        const client = document.createElement('div');
        client.className = 'tnsyr-client';
        win.appendChild(client);
        
        return win;
    }

    _createBuiltinControl(classKey, hwnd, text, style, width, height) {
        switch (classKey) {
            case 'button': return this._createButton(hwnd, text, style);
            case 'static': return this._createStatic(hwnd, text, style);
            case 'edit': return this._createEdit(hwnd, text, style);
            case 'listbox': return this._createListbox(hwnd, style);
            case 'combobox': return this._createCombobox(hwnd, style);
            case 'msctls_progress32': return this._createProgressBar(hwnd, style);
            default:
                const el = document.createElement('div');
                el.className = 'tnsyr-control';
                el.textContent = text || '';
                return el;
        }
    }

    _createButton(hwnd, text, style) {
        const BS_CHECKBOX = 0x0002;
        const BS_AUTOCHECKBOX = 0x0003;
        const BS_RADIOBUTTON = 0x0004;
        const BS_GROUPBOX = 0x0007;
        const BS_AUTORADIOBUTTON = 0x0009;
        const BS_DEFPUSHBUTTON = 0x0001;
        
        const btnType = style & 0x000F;
        
        if (btnType === BS_CHECKBOX || btnType === BS_AUTOCHECKBOX) {
            const el = document.createElement('div');
            el.className = 'tnsyr-checkbox';
            
            const box = document.createElement('div');
            box.className = 'tnsyr-checkbox-box';
            el.appendChild(box);
            
            const label = document.createElement('span');
            label.textContent = text || '';
            el.appendChild(label);
            
            el.onclick = () => {
                const win = this.windows.get(hwnd);
                if (win && win.enabled) {
                    if (btnType === BS_AUTOCHECKBOX) {
                        el.classList.toggle('checked');
                        win.controlData.checked = el.classList.contains('checked');
                    }
                    if (win.parent) {
                        this.postMessage(win.parent, 0x0111, win.controlId, hwnd);
                    }
                }
            };
            return el;
            
        } else if (btnType === BS_RADIOBUTTON || btnType === BS_AUTORADIOBUTTON) {
            const el = document.createElement('div');
            el.className = 'tnsyr-radio';
            
            const circle = document.createElement('div');
            circle.className = 'tnsyr-radio-circle';
            el.appendChild(circle);
            
            const label = document.createElement('span');
            label.textContent = text || '';
            el.appendChild(label);
            
            el.onclick = () => {
                const win = this.windows.get(hwnd);
                if (win && win.enabled) {
                    if (btnType === BS_AUTORADIOBUTTON) {
                        this._uncheckRadioSiblings(hwnd);
                        el.classList.add('checked');
                        win.controlData.checked = true;
                    }
                    if (win.parent) {
                        this.postMessage(win.parent, 0x0111, win.controlId, hwnd);
                    }
                }
            };
            return el;
            
        } else if (btnType === BS_GROUPBOX) {
            const el = document.createElement('div');
            el.className = 'tnsyr-groupbox';
            
            const label = document.createElement('div');
            label.className = 'tnsyr-groupbox-label';
            label.textContent = text || '';
            el.appendChild(label);
            return el;
            
        } else {
            // Push button
            const el = document.createElement('button');
            el.className = 'tnsyr-button';
            if (btnType === BS_DEFPUSHBUTTON) el.classList.add('default');
            el.textContent = text || '';
            
            el.onclick = () => {
                const win = this.windows.get(hwnd);
                if (win && win.enabled && win.parent) {
                    this.postMessage(win.parent, 0x0111, win.controlId, hwnd);
                }
            };
            return el;
        }
    }

    _createStatic(hwnd, text, style) {
        const SS_CENTER = 0x0001;
        const SS_RIGHT = 0x0002;
        const SS_SUNKEN = 0x1000;
        
        const el = document.createElement('div');
        el.className = 'tnsyr-static';
        
        if ((style & 0x000F) === SS_CENTER) el.classList.add('center');
        if ((style & 0x000F) === SS_RIGHT) el.classList.add('right');
        if (style & SS_SUNKEN) el.classList.add('sunken');
        
        el.textContent = text || '';
        return el;
    }

    _createEdit(hwnd, text, style) {
        const ES_MULTILINE = 0x0004;
        const ES_PASSWORD = 0x0020;
        const ES_READONLY = 0x0800;
        const ES_NUMBER = 0x2000;
        const ES_CENTER = 0x0001;
        const ES_RIGHT = 0x0002;
        
        const isMultiline = (style & ES_MULTILINE) !== 0;
        
        const el = isMultiline ? document.createElement('textarea') : document.createElement('input');
        el.className = 'tnsyr-edit';
        
        if (isMultiline) {
            el.classList.add('multiline');
            // Default to filling parent - MoveWindow will override if called
            el.style.position = 'absolute';
            el.style.left = '0px';
            el.style.top = '0px';
            el.style.width = '100%';
            el.style.height = '100%';
            el.style.resize = 'none';
        } else {
            el.type = (style & ES_PASSWORD) ? 'password' : 'text';
        }
        
        if (style & ES_READONLY) {
            el.readOnly = true;
            el.classList.add('readonly');
        }
        
        if (style & ES_NUMBER) el.classList.add('number');
        if ((style & 0x0003) === ES_CENTER) el.style.textAlign = 'center';
        if ((style & 0x0003) === ES_RIGHT) el.style.textAlign = 'right';
        
        el.value = text || '';
        
        el.addEventListener('input', () => {
            const win = this.windows.get(hwnd);
            if (win) {
                win.text = el.value;
                if (win.parent) {
                    this.postMessage(win.parent, 0x0111, (0x0300 << 16) | win.controlId, hwnd);
                }
            }
        });
        
        el.addEventListener('focus', () => {
            this.focusedWindow = hwnd;
        });
        
        return el;
    }

    _createListbox(hwnd, style) {
        const el = document.createElement('div');
        el.className = 'tnsyr-listbox';
        return el;
    }

    _createCombobox(hwnd, style) {
        const el = document.createElement('div');
        el.className = 'tnsyr-combobox';
        
        const input = document.createElement('input');
        input.className = 'tnsyr-combobox-input';
        el.appendChild(input);
        
        const btn = document.createElement('div');
        btn.className = 'tnsyr-combobox-button';
        btn.onclick = () => el.classList.toggle('open');
        el.appendChild(btn);
        
        const dropdown = document.createElement('div');
        dropdown.className = 'tnsyr-combobox-dropdown';
        el.appendChild(dropdown);
        
        return el;
    }

    _createProgressBar(hwnd, style) {
        const el = document.createElement('div');
        el.className = 'tnsyr-progress';
        
        const bar = document.createElement('div');
        bar.className = 'tnsyr-progress-bar';
        bar.style.width = '0%';
        el.appendChild(bar);
        
        return el;
    }

    _uncheckRadioSiblings(hwnd) {
        const win = this.windows.get(hwnd);
        if (!win || !win.parent) return;
        
        const parentWin = this.windows.get(win.parent);
        if (!parentWin) return;
        
        for (const sibHwnd of parentWin.children) {
            if (sibHwnd === hwnd) continue;
            const sib = this.windows.get(sibHwnd);
            const sibEl = this.elements.get(sibHwnd);
            if (sib && sibEl && sib.className.toLowerCase() === 'button') {
                sibEl.classList.remove('checked');
                if (sib.controlData) sib.controlData.checked = false;
            }
        }
    }

    _setupDragging(hwnd, dragHandle, win) {
        let dragging = false;
        let startX, startY, startLeft, startTop;
        
        dragHandle.addEventListener('mousedown', (e) => {
            if (e.target.classList.contains('tnsyr-titlebar-btn')) return;
            dragging = true;
            startX = e.clientX;
            startY = e.clientY;
            startLeft = parseInt(win.style.left) || 0;
            startTop = parseInt(win.style.top) || 0;
            this.bringToFront(hwnd);
            this.setActiveWindow(hwnd);
            e.preventDefault();
        });
        
        document.addEventListener('mousemove', (e) => {
            if (!dragging) return;
            win.style.left = (startLeft + e.clientX - startX) + 'px';
            win.style.top = (startTop + e.clientY - startY) + 'px';
        });
        
        document.addEventListener('mouseup', () => {
            if (dragging) {
                dragging = false;
                const winInfo = this.windows.get(hwnd);
                if (winInfo) {
                    winInfo.x = parseInt(win.style.left);
                    winInfo.y = parseInt(win.style.top);
                }
            }
        });
    }

    _setupWindowEvents(hwnd, element, winInfo) {
        element.addEventListener('mousedown', (e) => {
            if (!winInfo.parent) {
                this.bringToFront(hwnd);
                this.setActiveWindow(hwnd);
            }
            this.focusedWindow = hwnd;
            
            const rect = element.getBoundingClientRect();
            const x = e.clientX - rect.left;
            const y = e.clientY - rect.top;
            this.postMessage(hwnd, 0x0201, 0x0001, ((y & 0xFFFF) << 16) | (x & 0xFFFF));
        });
        
        element.addEventListener('mouseup', (e) => {
            const rect = element.getBoundingClientRect();
            const x = e.clientX - rect.left;
            const y = e.clientY - rect.top;
            this.postMessage(hwnd, 0x0202, 0, ((y & 0xFFFF) << 16) | (x & 0xFFFF));
        });
    }

    // ==================== Window Management ====================

    showWindow(hwnd, cmdShow) {
        const win = this.windows.get(hwnd);
        const el = this.elements.get(hwnd);
        if (!win || !el) return false;
        
        win.visible = cmdShow !== 0;
        el.style.display = win.visible ? '' : 'none';
        
        if (win.visible) {
            this.postMessage(hwnd, 0x0018, 1, 0);
            // Send WM_SIZE with client area dimensions
            const client = el.querySelector('.tnsyr-client') || el;
            const cw = win.width - (el.querySelector('.tnsyr-client') ? 4 : 0);
            const ch = win.height - (el.querySelector('.tnsyr-titlebar') ? 30 : 0) - 4;
            this.postMessage(hwnd, 0x0005, 0, (Math.max(0, ch) << 16) | Math.max(0, cw));
            if (!win.parent) this.setActiveWindow(hwnd);
        }
        return true;
    }

    updateWindow(hwnd) {
        this.postMessage(hwnd, 0x000F, 0, 0);
        return true;
    }

    destroyWindow(hwnd) {
        const win = this.windows.get(hwnd);
        const el = this.elements.get(hwnd);
        if (!win) return false;
        
        for (const child of [...win.children]) this.destroyWindow(child);
        
        this.postMessage(hwnd, 0x0002, 0, 0);
        
        if (el && el.parentNode) el.parentNode.removeChild(el);
        
        if (win.parent) {
            const parent = this.windows.get(win.parent);
            if (parent) {
                const idx = parent.children.indexOf(hwnd);
                if (idx >= 0) parent.children.splice(idx, 1);
            }
        }
        
        this.windows.delete(hwnd);
        this.elements.delete(hwnd);
        return true;
    }

    bringToFront(hwnd) {
        const el = this.elements.get(hwnd);
        if (el) {
            this.topZIndex++;
            el.style.zIndex = this.topZIndex;
        }
    }

    setActiveWindow(hwnd) {
        if (this.activeWindow && this.activeWindow !== hwnd) {
            const oldEl = this.elements.get(this.activeWindow);
            if (oldEl) oldEl.classList.remove('active');
        }
        
        this.activeWindow = hwnd;
        const el = this.elements.get(hwnd);
        if (el) el.classList.add('active');
    }

    setCapture(hwnd) { this.capturedWindow = hwnd; return hwnd; }
    releaseCapture() { this.capturedWindow = 0; return true; }
    getCapture() { return this.capturedWindow; }

    setFocus(hwnd) {
        const old = this.focusedWindow;
        this.focusedWindow = hwnd;
        
        const el = this.elements.get(hwnd);
        if (el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA' || el.tagName === 'BUTTON')) {
            el.focus();
        }
        return old;
    }

    getFocus() { return this.focusedWindow; }

    moveWindow(hwnd, x, y, width, height, repaint) {
        const win = this.windows.get(hwnd);
        const el = this.elements.get(hwnd);
        if (!win || !el) return false;
        
        if (x !== undefined) { win.x = x; el.style.left = x + 'px'; }
        if (y !== undefined) { win.y = y; el.style.top = y + 'px'; }
        if (width !== undefined) { win.width = width; el.style.width = width + 'px'; }
        if (height !== undefined) { win.height = height; el.style.height = height + 'px'; }
        
        return true;
    }

    enableWindow(hwnd, enable) {
        const win = this.windows.get(hwnd);
        const el = this.elements.get(hwnd);
        if (!win) return false;
        
        const was = win.enabled;
        win.enabled = enable;
        
        if (el) {
            if (enable) {
                el.classList.remove('disabled');
                el.removeAttribute('disabled');
            } else {
                el.classList.add('disabled');
                el.setAttribute('disabled', 'disabled');
            }
        }
        return was;
    }

    // ==================== Window Properties ====================

    setWindowText(hwnd, text) {
        const win = this.windows.get(hwnd);
        const el = this.elements.get(hwnd);
        if (!win) return false;
        
        win.text = text;
        
        if (el) {
            if (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA') {
                el.value = text;
            } else if (el.classList.contains('tnsyr-window')) {
                const tt = el.querySelector('.tnsyr-titlebar-text');
                if (tt) tt.textContent = text;
            } else {
                const textEl = el.querySelector('span') || el;
                textEl.textContent = text;
            }
        }
        return true;
    }

    getWindowText(hwnd) {
        const win = this.windows.get(hwnd);
        const el = this.elements.get(hwnd);
        if (!win) return '';
        
        if (el && (el.tagName === 'INPUT' || el.tagName === 'TEXTAREA')) {
            return el.value;
        }
        return win.text || '';
    }

    getWindowTextLength(hwnd) { return this.getWindowText(hwnd).length; }

    getWindowLong(hwnd, index) {
        const win = this.windows.get(hwnd);
        if (!win) return 0;
        
        switch (index) {
            case -16: return win.style;
            case -20: return win.exStyle;
            case -12: return win.controlId;
            case -21: return win.userData;
            case -4: return win.wndProc;
            default: return 0;
        }
    }

    setWindowLong(hwnd, index, value) {
        const win = this.windows.get(hwnd);
        if (!win) return 0;
        
        let old = 0;
        switch (index) {
            case -16: old = win.style; win.style = value; break;
            case -20: old = win.exStyle; win.exStyle = value; break;
            case -21: old = win.userData; win.userData = value; break;
            case -4: old = win.wndProc; win.wndProc = value; break;
        }
        return old;
    }

    getParent(hwnd) {
        const win = this.windows.get(hwnd);
        return win ? win.parent : 0;
    }

    // ==================== Rectangle/Metrics ====================

    getClientRect(hwnd) {
        const el = this.elements.get(hwnd);
        if (!el) return null;
        
        const client = el.querySelector('.tnsyr-client') || el;
        const rect = client.getBoundingClientRect();
        return { left: 0, top: 0, right: Math.floor(rect.width), bottom: Math.floor(rect.height) };
    }

    getWindowRect(hwnd) {
        const el = this.elements.get(hwnd);
        if (!el) return null;
        
        const rect = el.getBoundingClientRect();
        return {
            left: Math.floor(rect.left),
            top: Math.floor(rect.top),
            right: Math.floor(rect.right),
            bottom: Math.floor(rect.bottom)
        };
    }

    getSystemMetrics(index) { return this.systemMetrics[index] || 0; }

    // ==================== Message Queue ====================

    postMessage(hwnd, msg, wParam, lParam) {
        this.messageQueue.push({
            hwnd, message: msg, wParam, lParam, time: Date.now(), pt: { x: 0, y: 0 }
        });
    }

    getMessage() { return this.messageQueue.shift() || null; }
    
    peekMessage(remove = false) {
        if (this.messageQueue.length === 0) return null;
        return remove ? this.messageQueue.shift() : this.messageQueue[0];
    }

    translateMessage(msg) { return 1; }

    defWindowProc(hwnd, msg, wParam, lParam) {
        switch (msg) {
            case 0x0010: this.destroyWindow(hwnd); return 0;
            case 0x0002: this.postMessage(0, 0x0012, 0, 0); return 0;
            default: return 0;
        }
    }

    // ==================== Painting/GDI ====================

    invalidateRect(hwnd, rect, erase) {
        this.postMessage(hwnd, 0x000F, 0, 0);
        return true;
    }

    getDC(hwnd) {
        const hdc = this.nextHdc++;
        const win = hwnd ? this.windows.get(hwnd) : null;
        const el = hwnd ? this.elements.get(hwnd) : null;
        
        let canvas;
        if (el) {
            const client = el.querySelector('.tnsyr-client') || el;
            canvas = client.querySelector('.tnsyr-gdi-canvas');
            if (!canvas) {
                canvas = document.createElement('canvas');
                canvas.className = 'tnsyr-gdi-canvas';
                canvas.width = client.clientWidth || 100;
                canvas.height = client.clientHeight || 100;
                client.appendChild(canvas);
            }
        }
        
        this.dcs.set(hdc, {
            hwnd, window: win, element: el, canvas,
            ctx: canvas ? canvas.getContext('2d') : null,
            textColor: '#000000', bkColor: '#FFFFFF', bkMode: 2,
            penColor: '#000000', penWidth: 1, brushColor: '#FFFFFF',
            font: '12px Segoe UI'
        });
        
        return hdc;
    }

    releaseDC(hwnd, hdc) { this.dcs.delete(hdc); return 1; }
    beginPaint(hwnd) { return this.getDC(hwnd); }
    endPaint(hwnd, hdc) { this.releaseDC(hwnd, hdc); return true; }

    setTextColor(hdc, color) {
        const dc = this.dcs.get(hdc);
        if (dc) { const old = dc.textColor; dc.textColor = this._colorRefToCSS(color); return old; }
        return 0;
    }

    setBkColor(hdc, color) {
        const dc = this.dcs.get(hdc);
        if (dc) { const old = dc.bkColor; dc.bkColor = this._colorRefToCSS(color); return old; }
        return 0;
    }

    setBkMode(hdc, mode) {
        const dc = this.dcs.get(hdc);
        if (dc) { const old = dc.bkMode; dc.bkMode = mode; return old; }
        return 0;
    }

    textOut(hdc, x, y, text) {
        const dc = this.dcs.get(hdc);
        if (!dc || !dc.ctx) return false;
        
        if (dc.bkMode === 2) {
            dc.ctx.fillStyle = dc.bkColor;
            const m = dc.ctx.measureText(text);
            dc.ctx.fillRect(x, y - 12, m.width, 16);
        }
        
        dc.ctx.fillStyle = dc.textColor;
        dc.ctx.font = dc.font;
        dc.ctx.fillText(text, x, y);
        return true;
    }

    rectangle(hdc, left, top, right, bottom) {
        const dc = this.dcs.get(hdc);
        if (!dc || !dc.ctx) return false;
        
        if (dc.brushColor) {
            dc.ctx.fillStyle = dc.brushColor;
            dc.ctx.fillRect(left, top, right - left, bottom - top);
        }
        if (dc.penColor && dc.penWidth > 0) {
            dc.ctx.strokeStyle = dc.penColor;
            dc.ctx.lineWidth = dc.penWidth;
            dc.ctx.strokeRect(left, top, right - left, bottom - top);
        }
        return true;
    }

    getStockObject(index) { return index; }

    createSolidBrush(color) {
        const h = this.nextGdiObj++;
        this.gdiObjects.set(h, { type: 'brush', color: this._colorRefToCSS(color) });
        return h;
    }

    selectObject(hdc, hObj) {
        const dc = this.dcs.get(hdc);
        if (!dc) return 0;
        
        const obj = this.gdiObjects.get(hObj) || this.stockObjects[hObj];
        if (!obj) return 0;
        
        if (obj.type === 'brush') dc.brushColor = obj.color;
        else if (obj.type === 'pen') { dc.penColor = obj.color; dc.penWidth = obj.width || 1; }
        return 0;
    }

    deleteObject(hObj) { this.gdiObjects.delete(hObj); return true; }

    _colorRefToCSS(c) {
        if (typeof c === 'string') return c;
        return `rgb(${c & 0xFF},${(c >> 8) & 0xFF},${(c >> 16) & 0xFF})`;
    }

    // ==================== Timers ====================

    setTimer(hwnd, timerId, elapse, timerProc) {
        const id = timerId || this.nextTimerId++;
        if (this.timers.has(id)) clearInterval(this.timers.get(id).intervalId);
        
        const intervalId = setInterval(() => {
            this.postMessage(hwnd, 0x0113, id, timerProc);
        }, elapse);
        
        this.timers.set(id, { hwnd, elapse, timerProc, intervalId });
        return id;
    }

    killTimer(hwnd, timerId) {
        const timer = this.timers.get(timerId);
        if (timer) {
            clearInterval(timer.intervalId);
            this.timers.delete(timerId);
            return true;
        }
        return false;
    }

    // ==================== Dialog Helpers ====================

    getDlgItem(hDlg, controlId) {
        const parent = this.windows.get(hDlg);
        if (!parent) return 0;
        
        for (const childHwnd of parent.children) {
            const child = this.windows.get(childHwnd);
            if (child && child.controlId === controlId) return childHwnd;
        }
        return 0;
    }

    setDlgItemText(hDlg, controlId, text) {
        const hwnd = this.getDlgItem(hDlg, controlId);
        return hwnd ? this.setWindowText(hwnd, text) : false;
    }

    getDlgItemText(hDlg, controlId) {
        const hwnd = this.getDlgItem(hDlg, controlId);
        return hwnd ? this.getWindowText(hwnd) : '';
    }

    // ==================== Control Messages ====================

    sendMessage(hwnd, msg, wParam, lParam) {
        const win = this.windows.get(hwnd);
        const el = this.elements.get(hwnd);
        if (!win) return 0;
        
        switch (msg) {
            case 0x00F0: return win.controlData.checked ? 1 : 0;
            case 0x00F1:
                win.controlData.checked = wParam !== 0;
                if (el) {
                    if (wParam) el.classList.add('checked');
                    else el.classList.remove('checked');
                }
                return 0;
            case 0x000C: this.setWindowText(hwnd, String(lParam)); return 1;
            case 0x000E: return this.getWindowTextLength(hwnd);
            default: return 0;
        }
    }

    // ==================== Misc ====================

    messageBox(hwnd, text, caption, type) {
        alert(`${caption}\n\n${text}`);
        return 1;
    }

    render() { /* HTML5 backend auto-updates */ }

    dumpWindows() {
        console.log('=== Windows ===');
        for (const [hwnd, win] of this.windows) {
            console.log(`0x${hwnd.toString(16)}: ${win.className} "${win.text}" id=${win.controlId}`);
        }
    }
}

// Export
if (typeof module !== 'undefined') module.exports = { Win32GUI_HTML5 };
if (typeof window !== 'undefined') {
    window.Win32GUI_HTML5 = Win32GUI_HTML5;
    window.Win32GUI = Win32GUI_HTML5;
}
