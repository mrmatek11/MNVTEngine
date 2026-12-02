// On-screen buttons for the web demo on phones: each one presses a keyboard key while a finger holds it.
// Shown only on touch screens. Not part of the engine: the demo workflow adds it to the exported page.
if (matchMedia('(pointer: coarse)').matches) {
    const css = 'position:fixed;bottom:calc(16px + env(safe-area-inset-bottom));width:72px;height:72px;border-radius:50%;' +
        'background:rgba(255,255,255,.15);border:2px solid rgba(255,255,255,.35);color:#fff;font:28px system-ui;' +
        'display:flex;align-items:center;justify-content:center;touch-action:none;user-select:none;-webkit-user-select:none;z-index:10';
    const button = (label, code, side) => {
        const b = document.createElement('div');
        b.textContent = label;
        b.style.cssText = css + ';' + side;
        const send = type => window.dispatchEvent(new KeyboardEvent(type, { code, key: code }));
        b.addEventListener('pointerdown', e => { e.preventDefault(); b.setPointerCapture(e.pointerId); b.style.background = 'rgba(255,255,255,.35)'; send('keydown'); });
        const up = () => { b.style.background = 'rgba(255,255,255,.15)'; send('keyup'); };
        b.addEventListener('pointerup', up);
        // Safari zooms on a double tap unless the touch events themselves are cancelled; pointer events still fire.
        ['touchstart', 'touchend'].forEach(type => b.addEventListener(type, e => e.preventDefault(), { passive: false }));
        b.addEventListener('pointercancel', up);
        document.body.appendChild(b);
    };
    button('◀', 'ArrowLeft', 'left:calc(16px + env(safe-area-inset-left))');
    button('▶', 'ArrowRight', 'left:calc(104px + env(safe-area-inset-left))');
    button('▲', 'Space', 'right:calc(16px + env(safe-area-inset-right))');
    button('II', 'Escape', 'right:calc(16px + env(safe-area-inset-right));top:calc(16px + env(safe-area-inset-top));bottom:auto;width:48px;height:48px;font-size:18px');
}
