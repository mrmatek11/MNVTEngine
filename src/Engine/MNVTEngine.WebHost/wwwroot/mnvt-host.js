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

// Microphone (WebAudioCapture.cs): its own context at the rate voice chat asks for; samples wait as 16-bit chunks until
// read. getUserMedia asks the player first; until they allow it, nothing is recorded.
let mic = null;

export function captureOpen(sampleRate) {
    const Context = window.AudioContext || window.webkitAudioContext;
    if (!Context || !navigator.mediaDevices?.getUserMedia) return 0;
    let context;
    try { context = new Context({ sampleRate }); } catch { context = new Context(); }
    const state = { context, chunks: [], available: 0, recording: false, stream: null, node: null };
    const resume = () => { if (context.state !== 'running') context.resume(); };
    ['pointerup', 'touchend', 'keydown'].forEach(type => window.addEventListener(type, resume));
    state.resume = resume;
    navigator.mediaDevices.getUserMedia({ audio: { echoCancellation: true, noiseSuppression: true, channelCount: 1 } }).then(stream => {
        if (mic !== state) { stream.getTracks().forEach(t => t.stop()); return; }
        state.stream = stream;
        const source = context.createMediaStreamSource(stream);
        const node = context.createScriptProcessor(1024, 1, 1);
        node.onaudioprocess = e => {
            if (!state.recording) return;
            const input = e.inputBuffer.getChannelData(0), chunk = new Int16Array(input.length);
            for (let i = 0; i < input.length; i++) chunk[i] = Math.max(-1, Math.min(1, input[i])) * 32767;
            state.chunks.push(chunk);
            state.available += chunk.length;
            while (state.available > sampleRate * 2) state.available -= state.chunks.shift().length; // keep 2 s at most
        };
        source.connect(node);
        node.connect(context.destination); // outputs silence; the node only runs when connected
        state.node = node;
        resume();
    }, () => { state.denied = true; });
    mic = state;
    return context.sampleRate;
}

export function captureRecord(on) { if (mic) { mic.recording = on; if (on) mic.resume(); } }

export function captureAvailable() { return mic ? mic.available : 0; }

export function captureRead(view) {
    if (!mic) return 0;
    const out = new Int16Array(view.length / 2);
    let n = 0;
    while (n < out.length && mic.chunks.length) {
        const chunk = mic.chunks[0], take = Math.min(chunk.length, out.length - n);
        out.set(chunk.subarray(0, take), n);
        n += take;
        if (take === chunk.length) mic.chunks.shift(); else mic.chunks[0] = chunk.subarray(take);
    }
    mic.available -= n;
    view.set(new Uint8Array(out.buffer, 0, n * 2));
    return n;
}

export function captureClose() {
    if (!mic) return;
    ['pointerup', 'touchend', 'keydown'].forEach(type => window.removeEventListener(type, mic.resume));
    mic.stream?.getTracks().forEach(t => t.stop());
    mic.node?.disconnect();
    mic.context.close();
    mic = null;
}
