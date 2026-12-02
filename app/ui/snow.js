// Winter: snow falls over the launcher, settles on the controls and keeps piling up - the pile per control is
// remembered across starts, so it grows a little more every time the launcher opens. One canvas above the UI
// (clicks pass through it), one animation frame loop, no dependencies. A click on a control shakes its own
// snow off again.
(() => {
  const canvas = document.getElementById('snow');
  if (!canvas) return;
  const ctx = canvas.getContext('2d');
  const reduce = window.matchMedia('(prefers-reduced-motion: reduce)');

  // what snow can rest on; also the controls a click clears. A ghost button has no surface to hold snow.
  const TARGETS = '.btn:not(.ghost), .news-card, .card, .status, .drawer-head';
  const STORE = 'laos-snow';
  const FLAKES = 130;        // snow in the air
  const AMBIENT_MS = 2200;   // one more flake on a random control while nothing lands there
  const CAP_MIN = 14;
  const CAP_MAX = 90;
  const BLOBS = 120;         // lumps in the shape of a pile, drawn as it grows
  const STICK = 0.15;        // of the flakes that touch a control, this many settle on it

  let w = 0, h = 0, dpr = 1;
  let piles = [];            // { el, key, x, y, w, count, cap }
  let flakes = [];
  let saved = load();        // key -> settled flakes
  let raf = 0, last = 0, tick = 0, ambient = 0, saveTimer = 0, running = false;

  function load() {
    try {
      const raw = localStorage.getItem(STORE);
      const data = raw ? JSON.parse(raw) : {};
      return data && typeof data === 'object' ? data : {};
    } catch {
      return {};
    }
  }

  // written at most every couple of seconds: a flake that lands must not cost a localStorage write
  function saveSoon() {
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => {
      try {
        localStorage.setItem(STORE, JSON.stringify(saved));
      } catch {
        // a locked store only costs the memory of the pile, never the snow itself
      }
    }, 1500);
  }

  /// Stable name of a control between starts: tag, classes and the position among its own kind.
  function keyOf(el, index) {
    const cls = [...el.classList].sort().join('.');
    return `${el.tagName.toLowerCase()}.${cls}:${index}`;
  }

  /// A tiny deterministic generator: one pile keeps its shape while it grows, and gets the same shape again
  /// after a restart.
  function seeded(key) {
    let h = 2166136261;
    for (let i = 0; i < key.length; i += 1) {
      h ^= key.charCodeAt(i);
      h = Math.imul(h, 16777619);
    }
    return () => {
      h = Math.imul(h ^ (h >>> 15), 2246822507);
      h = Math.imul(h ^ (h >>> 13), 3266489909);
      return ((h ^= h >>> 16) >>> 0) / 4294967296;
    };
  }

  /// The lumps of one pile: where along the edge, how high, how thick. Triangular distribution around the middle,
  /// so the pile is thick there and thin at the rounded corners.
  function shapeOf(key) {
    const rand = seeded(key);
    const lumps = [];
    for (let i = 0; i < BLOBS; i += 1) {
      const t = Math.min(1, Math.max(0, 0.5 + (rand() + rand() + rand() - 1.5) * 0.45));
      lumps.push({ t, f: 0.25 + rand() * 0.75, r: 0.8 + rand() * 1.5, a: 0.78 + rand() * 0.22 });
    }
    return lumps.sort((a, b) => b.r - a.r);   // big lumps first: a pile grows in its body, not its edge
  }

  function resize() {
    dpr = Math.min(2, window.devicePixelRatio || 1);
    w = window.innerWidth;
    h = window.innerHeight;
    canvas.width = Math.round(w * dpr);
    canvas.height = Math.round(h * dpr);
    canvas.style.width = `${w}px`;
    canvas.style.height = `${h}px`;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  }

  /// Reads the controls and their rectangles again (view switch, drawer, news, resize). The settled snow comes
  /// from the store, so a control that comes back keeps its pile.
  function layout() {
    if (window.innerWidth !== w || window.innerHeight !== h) resize();
    const seen = new Map();
    const next = [];
    for (const el of document.querySelectorAll(TARGETS)) {
      const rect = el.getBoundingClientRect();
      // hidden views have no rectangle, and something tiny is not worth snow
      if (rect.width < 24 || rect.height < 10) continue;
      const base = keyOf(el, 0).replace(/:\d+$/, '');
      const index = seen.get(base) || 0;
      seen.set(base, index + 1);
      const key = `${base}:${index}`;
      next.push({
        el,
        key,
        x: rect.left,
        y: rect.top,
        w: rect.width,
        count: Number(saved[key]) || 0,
        cap: Math.min(CAP_MAX, Math.max(CAP_MIN, Math.round(rect.width / 6))),
        shape: shapeOf(key),
      });
    }
    piles = next;
  }

  function spawn(top) {
    return {
      x: Math.random() * w,
      y: top ? -4 : Math.random() * h,
      r: 0.8 + Math.random() * 1.7,
      vy: 16 + Math.random() * 26,          // px per second: slow enough to look like snow
      drift: (Math.random() - 0.5) * 14,
      phase: Math.random() * Math.PI * 2,
      sway: 0.5 + Math.random() * 0.9,
    };
  }

  function step(dt) {
    for (const f of flakes) {
      f.phase += dt * f.sway;
      const nx = f.x + (Math.sin(f.phase) * f.drift + f.drift * 0.3) * dt;
      const ny = f.y + f.vy * dt;
      // A flake that crosses a control's top edge can stay there - that is the pile growing. Only some do: with
      // every flake settling, a control would be snowed in after 20 seconds instead of a few minutes.
      const land = Math.random() < STICK
        ? piles.find((p) => f.x > p.x + 4 && f.x < p.x + p.w - 4 && f.y <= p.y && ny >= p.y && p.count < p.cap)
        : null;
      if (land) {
        land.count += 1;
        saved[land.key] = land.count;
        saveSoon();
        Object.assign(f, spawn(true));
        continue;
      }
      f.x = nx;
      f.y = ny;
      if (f.y > h + 6 || f.x < -8 || f.x > w + 8) Object.assign(f, spawn(true));
    }
    // even without a hit the piles grow: the launcher looks snowed in a little more every minute it is open
    ambient += dt * 1000;
    if (ambient >= AMBIENT_MS) {
      ambient = 0;
      const open = piles.filter((p) => p.count < p.cap);
      if (open.length) {
        const p = open[Math.floor(Math.random() * open.length)];
        p.count += 1;
        saved[p.key] = p.count;
        saveSoon();
      }
    }
  }

  /// The pile: a band that sits on the top edge plus overlapping lumps above it, thickest in the middle and
  /// never over a label. Everything scales with the flakes that landed, so it visibly grows.
  function drawPile(p) {
    const n = Math.min(p.count, p.cap);
    if (!n) return;
    const height = Math.min(8, 1.3 + n * 0.17);
    const left = p.x + 3;
    const right = p.x + p.w - 3;
    const span = right - left;
    if (span < 8) return;
    // a first flake is a hint, not a cover; a control is fully covered well before its cap, so the last flakes
    // still make the pile a little higher
    const fullness = Math.min(1, n / Math.max(12, p.cap * 0.7));
    ctx.save();
    ctx.fillStyle = 'rgb(250, 253, 255)';
    ctx.shadowColor = 'rgba(148, 188, 220, 0.55)';
    ctx.shadowBlur = 3;
    // the ridge on the edge: overlapping circles, so it reads as one surface and not as a row of dots
    const step = 2.5;
    for (let x = left + 1; x < right - 1; x += step) {
      const t = (x - left) / span;
      const bell = Math.sin(Math.PI * t) ** 0.7;
      ctx.globalAlpha = (0.55 + 0.4 * bell) * fullness;
      const r = 1.1 + bell * 1.2;
      ctx.beginPath();
      ctx.arc(x, p.y - r * 0.45, r, 0, Math.PI * 2);
      ctx.fill();
    }
    // the body: the stored shape, of which only the front part is drawn
    const visible = Math.round(p.shape.length * fullness);
    for (let i = 0; i < visible; i += 1) {
      const s = p.shape[i];
      const bell = Math.sin(Math.PI * s.t) ** 0.8;
      ctx.globalAlpha = s.a * fullness;
      ctx.beginPath();
      ctx.arc(left + s.t * span, p.y - 0.6 - bell * height * s.f, s.r * (0.6 + 0.7 * bell), 0, Math.PI * 2);
      ctx.fill();
    }
    ctx.restore();
  }

  function draw() {
    ctx.clearRect(0, 0, w, h);
    for (const p of piles) drawPile(p);
    ctx.fillStyle = 'rgba(247, 251, 255, 0.92)';
    for (const f of flakes) {
      ctx.beginPath();
      ctx.arc(f.x, f.y, f.r, 0, Math.PI * 2);
      ctx.fill();
    }
  }

  function frame(now) {
    raf = requestAnimationFrame(frame);              // re-armed first: one bad frame must not end the snow
    const dt = Math.min(0.05, (now - last) / 1000);   // a stalled tab must not teleport every flake
    last = now;
    tick += 1;
    if (tick % 30 === 0) layout();                    // view switches and re-rendered news happen under us
    step(dt);
    draw();
  }

  function stop() {
    cancelAnimationFrame(raf);
    raf = 0;
    running = false;
  }

  document.addEventListener('visibilitychange', () => {
    if (document.hidden) stop();
    else if (!raf && !reduce.matches) start();
  });

  // a click shakes the snow off that control - the pile starts again from nothing
  document.addEventListener('click', (event) => {
    const el = event.target instanceof Element ? event.target.closest(TARGETS) : null;
    if (!el) return;
    const p = piles.find((candidate) => candidate.el === el);
    if (p && p.count) {
      p.count = 0;
      saved[p.key] = 0;
      saveSoon();
    }
  }, true);

  function start() {
    if (running) return;
    layout();
    if (reduce.matches) {
      // no falling snow, but the settled pile stays visible - drawn again once the views have their rectangles
      draw();
      setTimeout(() => { layout(); draw(); }, 500);
      setTimeout(() => { layout(); draw(); }, 1600);
      return;
    }
    flakes = Array.from({ length: FLAKES }, () => spawn(false));
    running = true;
    last = performance.now();
    raf = requestAnimationFrame(frame);
  }

  window.laosSnow = { start, layout, clear: () => { saved = {}; saveSoon(); layout(); } };
})();
