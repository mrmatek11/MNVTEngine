// SPDX-FileCopyrightText: 2026 Norbert Podbiegły (Norelock) <https://github.com/notnorelock>
// SPDX-License-Identifier: MIT
// Part of MNVTEngine. Last modified 2026-12-03.
//
// What .NET in the browser cannot do itself: ECDSA signature checks (Web Crypto, which needs https or localhost).

const bytes = b64 => Uint8Array.from(atob(b64), c => c.charCodeAt(0));

export async function verify(spki, data, signature) {
    const sig = bytes(signature);
    if (sig.length !== 64) return false;
    const key = await crypto.subtle.importKey('spki', bytes(spki), { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    return crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, sig, bytes(data));
}

// Web Audio output (WebAudioOutput.cs). ScriptProcessorNode is deprecated but is the one node that asks for samples on
// the main thread, where the game runs; it works in every browser, Safari on iOS included.
let audio = null, block = null;

export function audioOpen(fill) {
    const Context = window.AudioContext || window.webkitAudioContext;
    if (!Context) return 0;
    const context = new Context({ latencyHint: 'interactive' });
    const node = context.createScriptProcessor(2048, 1, 2); // an input channel is required by Safari
    node.onaudioprocess = e => {
        block = null;
        fill(e.outputBuffer.length);
        if (!block) return; // silence: the buffer starts zeroed
        const left = e.outputBuffer.getChannelData(0), right = e.outputBuffer.getChannelData(1);
        for (let i = 0; i < left.length; i++) { left[i] = block[2 * i]; right[i] = block[2 * i + 1]; }
    };
    node.connect(context.destination);
    // Browsers keep audio suspended until a gesture; iOS also needs it from a touch's own event.
    const resume = () => { if (context.state !== 'running') context.resume(); };
    const events = ['pointerup', 'touchend', 'keydown'];
    events.forEach(type => window.addEventListener(type, resume, { passive: true }));
    audio = { context, node, resume, events };
    return context.sampleRate;
}

export function audioPush(view) { block = new Float32Array(view.slice().buffer); }

export function audioClose() {
    if (!audio) return;
    audio.events.forEach(type => window.removeEventListener(type, audio.resume));
    audio.node.disconnect();
    audio.context.close();
    audio = null;
}

export function storageKeys(prefix) {
    const keys = [];
    for (let i = 0; i < localStorage.length; i++) { const key = localStorage.key(i); if (key.startsWith(prefix)) keys.push(key); }
    return keys;
}

export function storageGet(key) { return localStorage.getItem(key) ?? ''; }

export function storageSet(key, value) {
    try { localStorage.setItem(key, value); return true; } catch { return false; }
}

export function storageRemove(key) { localStorage.removeItem(key); }
