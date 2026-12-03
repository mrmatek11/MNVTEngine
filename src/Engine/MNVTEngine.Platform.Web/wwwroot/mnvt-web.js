// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-03.
//
// The browser side of WebWindow (C#): DOM events queue here and WebWindow drains them once per frame (WebEvents.cs
// lists the layout); requestAnimationFrame drives the frame loop.

let canvas, textInput, frameNow = null, wantsText = false, keys = new Map(), queue = [], pasted = null, running = false;

const push = (...words) => { queue.push(...words); };

/** Called from a touch's own event (Safari allows focus() only there): the phone keyboard follows the text field. */
function syncKeyboard() {
    if (!wantsText && frameNow) frameNow(performance.now());
    if (wantsText) textInput.focus({ preventScroll: true });
    else textInput.blur();
}

export function init(canvasId, keyCodes) {
    canvas = document.getElementById(canvasId);
    if (!canvas) return false;
    // Phone keyboards open only for a focused input, and only from a touch's own event: focus() in pointerup.
    textInput = document.createElement('input');
    Object.assign(textInput, { type: 'text', autocomplete: 'off', autocapitalize: 'off', spellcheck: false, ariaHidden: 'true' });
    textInput.setAttribute('autocorrect', 'off');
    textInput.style.cssText = 'position:fixed;left:0;top:0;width:1px;height:1px;opacity:0;border:0;padding:0;font-size:16px;pointer-events:none'; // 16px: Safari zooms smaller fields
    document.body.appendChild(textInput);
    // Safari still scrolls toward a focused field and keeps the offset after the keyboard closes: half the screen black.
    const unscroll = () => { if (window.scrollX || window.scrollY) window.scrollTo(0, 0); };
    textInput.addEventListener('blur', unscroll);
    window.visualViewport?.addEventListener('resize', unscroll);
    window.visualViewport?.addEventListener('scroll', unscroll);
    keyCodes.forEach((code, i) => { if (code) keys.set(code, i); });
    const gameKey = e => !e.ctrlKey && !e.metaKey && !['F5', 'F11', 'F12'].includes(e.code);
    window.addEventListener('keydown', e => {
        const key = keys.get(e.code || e.key); // soft keyboards often leave code empty: Backspace and Enter still match by key
        if (key !== undefined) push(1, key, 0);
        if (e.key.length === 1 && !e.ctrlKey && !e.metaKey) push(3, e.key.codePointAt(0), 0);
        if (gameKey(e)) e.preventDefault(); // no page scrolling or focus moves; Ctrl+C/V still reach copy and paste
    });
    window.addEventListener('keyup', e => { const key = keys.get(e.code || e.key); if (key !== undefined) push(2, key, 0); });
    window.addEventListener('blur', () => push(8, 0, 0));
    window.addEventListener('paste', e => { pasted = e.clipboardData ? e.clipboardData.getData('text') : null; });
    const button = b => b === 0 ? 0 : b === 2 ? 1 : b === 1 ? 2 : -1;
    const at = e => { const r = canvas.getBoundingClientRect(); push(6, Math.round((e.clientX - r.left) * 64), Math.round((e.clientY - r.top) * 64)); };
    canvas.addEventListener('pointerdown', e => { at(e); const b = button(e.button); if (b >= 0) push(4, b, 0); canvas.setPointerCapture(e.pointerId); canvas.focus(); });
    const up = e => {
        at(e);
        if (e.type === 'pointerup' && e.pointerType !== 'mouse') syncKeyboard();
        const b = button(e.button);
        if (b >= 0) push(5, b, 0);
    };
    canvas.addEventListener('pointerup', up);
    canvas.addEventListener('pointercancel', up); // a touch the browser took over (a system gesture) is released too
    canvas.addEventListener('pointermove', at);
    canvas.addEventListener('touchend', syncKeyboard);
    canvas.addEventListener('contextmenu', e => e.preventDefault());
    // Safari on iOS ignores user-scalable=no: its own pinch and double-tap zoom are stopped here.
    ['gesturestart', 'gesturechange', 'dblclick'].forEach(type => document.addEventListener(type, e => e.preventDefault(), { passive: false }));
    canvas.addEventListener('wheel', e => {
        // One notch is 1, as on the desktop; up is positive.
        const scale = e.deltaMode === 1 ? 1 / 3 : e.deltaMode === 2 ? 1 : 1 / 100;
        push(7, Math.round(-e.deltaX * scale * 1000), Math.round(-e.deltaY * scale * 1000));
        e.preventDefault();
    }, { passive: false });
    return true;
}

/** Header [count, framebuffer w, h, css w, h, fullscreen], then count events of 3 words; returns the words written. */
export function drain(view) {
    const dpr = window.devicePixelRatio || 1, w = canvas.clientWidth, h = canvas.clientHeight;
    const max = Math.floor((view.length / 4 - 6) / 3);
    const count = Math.min(max, queue.length / 3);
    const words = new Int32Array(6 + count * 3);
    words.set([count, Math.round(w * dpr), Math.round(h * dpr), w, h, document.fullscreenElement === canvas ? 1 : 0]);
    words.set(queue.slice(0, count * 3), 6);
    queue = queue.slice(count * 3);
    view.set(new Uint8Array(words.buffer));
    return words.length;
}

export function start(frame) {
    running = true;
    frameNow = now => { if (running) frame(now); };
    const tick = now => { if (!running) return; frame(now); requestAnimationFrame(tick); };
    requestAnimationFrame(tick);
}

export function stop() { running = false; }

export function setTitle(title) { document.title = title; }

export function setFullscreen(on) {
    if (on && document.fullscreenElement !== canvas) canvas.requestFullscreen?.().catch(() => {}); // refused outside a user gesture
    if (!on && document.fullscreenElement) document.exitFullscreen();
}

export function setSize(w, h) { canvas.style.width = w + 'px'; canvas.style.height = h + 'px'; }

export function setTextEntry(on) {
    wantsText = on;
    if (!on) textInput.blur();
}

export function clipboard() { return pasted; }

export function setClipboard(text) { pasted = text; navigator.clipboard?.writeText(text).catch(() => {}); }
