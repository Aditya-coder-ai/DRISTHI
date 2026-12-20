import { MEDIA } from '../config/content';
import { FRAGMENT_SHADER, VERTEX_SHADER } from './shader';

type Vec3 = [number, number, number];

interface GradientMap {
  shadow: string;
  mid: string;
  high: string;
  amount: number;
}

interface StageOptions {
  src: string;
  poster: string;
  focus: [number, number];
  zoom: number;
  playbackRate: number;
  crossfade?: boolean;
  lift: Vec3;
  gamma: Vec3;
  gain: Vec3;
  contrast: number;
  saturation: number;
  map?: GradientMap;
  grain: number;
  grainSize: number;
  halation: number;
  halationColor: string;
  aberration: number;
  vignette: number;
  style: 'none' | 'halftone' | 'dither' | 'scan';
  styleMix: number;
  styleScale: number;
  depth: number;
  lens: 'none' | 'style' | 'thermal' | 'invert';
  lensRadius: number;
  pointerTarget?: HTMLElement;
}

interface TreatedHandle {
  video: HTMLVideoElement;
  webgl: boolean;
  set: (partial: Partial<StageOptions>) => void;
  destroy: () => void;
}

interface SlotRecord {
  host: HTMLElement;
  section: HTMLElement;
  opts: () => StageOptions;
  view?: (handle: TreatedHandle) => void;
  dist: () => number;
  building?: boolean;
  cancelPending?: () => void;
  treated?: TreatedHandle;
  canvas?: HTMLCanvasElement;
}

function hexToRgb(hex: string): Vec3 {
  const clean = hex.replace('#', '');
  const full = clean.length === 3 ? clean.split('').map((c) => c + c).join('') : clean;
  const num = Number.parseInt(full, 16);
  return [((num >> 16) & 255) / 255, ((num >> 8) & 255) / 255, (num & 255) / 255];
}

function isMobile(): boolean {
  return window.innerWidth < 720;
}

function prefersReducedMotion(): boolean {
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

const PRESET_NOIR_TECH = {
  contrast: 1.12,
  saturation: 0.85,
  gamma: [1.05, 1.02, 1] as Vec3,
  lift: [0.004, 0.006, 0.012] as Vec3,
  gain: [1, 1, 1] as Vec3,
  grain: 0.07,
  grainSize: 1.6,
  halation: 0.55,
  halationColor: '#7fd6ff',
  aberration: 0.002,
  vignette: 0.5,
};

const PRESET_WARM_FILM = {
  contrast: 1.04,
  saturation: 0.92,
  gamma: [1, 1, 1] as Vec3,
  gain: [1.03, 1, 0.95] as Vec3,
  lift: [0.02, 0.012, 0.006] as Vec3,
  grain: 0.09,
  grainSize: 1.8,
  halation: 0.6,
  halationColor: '#ff9a62',
  aberration: 0.0012,
  vignette: 0.38,
};

function heroOpts(): StageOptions {
  const sm = isMobile();
  return {
    ...PRESET_WARM_FILM,
    src: MEDIA.heroVideo,
    poster: MEDIA.heroPoster,
    focus: sm ? [0.56, 0.6] : [0.5, 0.5],
    zoom: sm ? 1.3 : 1.1,
    playbackRate: 0.85,
    crossfade: true,
    gain: [1.5, 1.6, 1.75],
    lift: [0.035, 0.05, 0.08],
    contrast: 0.98,
    saturation: 1.1,
    map: { shadow: '#1448C4', mid: '#2A72E6', high: '#F5F9FF', amount: 0.5 },
    grain: 0.085,
    grainSize: 1.7,
    halation: 0.55,
    halationColor: '#ffd8b0',
    aberration: 0.0016,
    vignette: 0.2,
    depth: 0.022,
    lens: 'style',
    lensRadius: sm ? 0.1 : 0.17,
    style: 'none',
    styleMix: 0,
    styleScale: 6,
  };
}

function bandOpts(): StageOptions {
  const sm = isMobile();
  return {
    ...PRESET_NOIR_TECH,
    src: MEDIA.bandVideo,
    poster: MEDIA.bandPoster,
    focus: sm ? [0.45, 0.5] : [0.37, 0.5],
    zoom: sm ? 1 : 1.4,
    playbackRate: 0.85,
    crossfade: true,
    gain: [1.08, 1.1, 1.18],
    contrast: 1.1,
    saturation: 0.9,
    map: { shadow: '#000000', mid: '#1E5FD6', high: '#F5F9FF', amount: 0.34 },
    grain: 0.07,
    halation: 0.9,
    halationColor: '#6ea2ff',
    aberration: 0.002,
    vignette: 0.55,
    depth: 0.02,
    lens: 'style',
    lensRadius: sm ? 0.1 : 0.2,
    style: 'none',
    styleMix: 0,
    styleScale: 6,
  };
}

function docsOpts(): StageOptions {
  const sm = isMobile();
  return {
    ...PRESET_WARM_FILM,
    src: MEDIA.docsVideo,
    poster: MEDIA.docsPoster,
    focus: sm ? [0.6, 0.5] : [0.55, 0.5],
    zoom: sm ? 1 : 1.25,
    playbackRate: 0.85,
    crossfade: true,
    gain: [1.2, 1.28, 1.4],
    lift: [0.03, 0.028, 0.02],
    map: { shadow: '#0A3399', mid: '#1E5FD6', high: '#F5F9FF', amount: 0.45 },
    grain: 0.1,
    halation: 0.6,
    halationColor: '#ffbf8c',
    vignette: 0.3,
    depth: 0.012,
    lens: 'style',
    lensRadius: 0.22,
    style: 'none',
    styleMix: 0,
    styleScale: 6,
  };
}

function createVideo(
  src: string,
  poster?: string,
  preload: 'none' | 'metadata' | 'auto' = 'metadata',
): HTMLVideoElement {
  const v = document.createElement('video');
  v.muted = true;
  v.loop = true;
  v.playsInline = true;
  v.preload = preload;
  v.crossOrigin = 'anonymous';
  v.setAttribute('muted', '');
  v.setAttribute('playsinline', '');
  if (preload !== 'none') {
    v.src = src;
  }
  if (poster) v.poster = poster;
  return v;
}

function getDprCap(): number {
  const isTouch =
    window.matchMedia('(pointer: coarse)').matches || navigator.maxTouchPoints > 0;
  return isTouch ? 1.5 : 2;
}

function scheduleIdle(fn: () => void, timeoutMs = 900): () => void {
  const win = window as Window & {
    requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number;
    cancelIdleCallback?: (id: number) => void;
  };
  let cancelled = false;
  let idleId = 0;
  let timerId = 0;
  const rafId = requestAnimationFrame(() => {
    if (cancelled) return;
    if (typeof win.requestIdleCallback === 'function') {
      idleId = win.requestIdleCallback(() => {
        if (!cancelled) fn();
      }, { timeout: timeoutMs });
    } else {
      timerId = window.setTimeout(() => {
        if (!cancelled) fn();
      }, 120);
    }
  });
  return () => {
    cancelled = true;
    cancelAnimationFrame(rafId);
    if (idleId && typeof win.cancelIdleCallback === 'function') {
      win.cancelIdleCallback(idleId);
    }
    if (timerId) window.clearTimeout(timerId);
  };
}

function mountWebGLStage(canvas: HTMLCanvasElement, initial: StageOptions): TreatedHandle {
  const reduced = prefersReducedMotion();
  let opts: StageOptions = { ...initial };
  // Primary video fetches metadata only until ready; secondary crossfade video stays
  // unattached (preload="none", no src) until vidA decodes its first frame (readyState >= 2).
  const vidA = createVideo(opts.src, opts.poster, 'metadata');
  let vidB: HTMLVideoElement | null = null;
  let vidBReady = false;
  const pointerTarget = opts.pointerTarget ?? canvas.parentElement ?? canvas;

  const gl = canvas.getContext('webgl2', {
    antialias: false,
    alpha: false,
    powerPreference: 'high-performance',
  });

  if (!gl) {
    vidA.className = 'stage-fallback';
    vidA.style.filter = 'contrast(1.08) saturate(0.95) brightness(1.05)';
    canvas.replaceWith(vidA);
    vidA.addEventListener('loadeddata', () => vidA.classList.add('ready'), { once: true });
    if (!reduced) {
      vidA.play().catch(() => {});
    }
    return {
      video: vidA,
      webgl: false,
      set() {},
      destroy() {
        vidA.pause();
        vidA.removeAttribute('src');
        vidA.remove();
      },
    };
  }

  const compile = (type: number, source: string): WebGLShader => {
    const shader = gl.createShader(type);
    if (!shader) throw new Error('Unable to create WebGL shader');
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      const log = gl.getShaderInfoLog(shader) ?? 'Shader compile error';
      gl.deleteShader(shader);
      throw new Error(log);
    }
    return shader;
  };

  const program = gl.createProgram();
  if (!program) throw new Error('Unable to create WebGL program');
  gl.attachShader(program, compile(gl.VERTEX_SHADER, VERTEX_SHADER));
  gl.attachShader(program, compile(gl.FRAGMENT_SHADER, FRAGMENT_SHADER));
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) {
    throw new Error(gl.getProgramInfoLog(program) ?? 'Program link error');
  }
  gl.useProgram(program);

  const buf = gl.createBuffer();
  gl.bindBuffer(gl.ARRAY_BUFFER, buf);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  const posLoc = gl.getAttribLocation(program, 'p');
  gl.enableVertexAttribArray(posLoc);
  gl.vertexAttribPointer(posLoc, 2, gl.FLOAT, false, 0, 0);
  gl.pixelStorei(gl.UNPACK_FLIP_Y_WEBGL, true);

  const locCache = new Map<string, WebGLUniformLocation | null>();
  const loc = (name: string): WebGLUniformLocation | null => {
    if (!locCache.has(name)) locCache.set(name, gl.getUniformLocation(program, name));
    return locCache.get(name) ?? null;
  };

  const makeTex = (unit: number): WebGLTexture => {
    const tex = gl.createTexture();
    if (!tex) throw new Error('Unable to create WebGL texture');
    gl.activeTexture(gl.TEXTURE0 + unit);
    gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texImage2D(
      gl.TEXTURE_2D,
      0,
      gl.RGBA,
      1,
      1,
      0,
      gl.RGBA,
      gl.UNSIGNED_BYTE,
      new Uint8Array([30, 95, 214, 255]),
    );
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MAG_FILTER, gl.LINEAR);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
    gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
    return tex;
  };

  const texA = makeTex(0);
  const texB = makeTex(1);
  gl.uniform1i(loc('uA'), 0);
  gl.uniform1i(loc('uB'), 1);

  const ptr = { x: 0, y: 0, tx: 0, ty: 0, on: 0, idle: 0 };
  const onPointerMove = (e: PointerEvent) => {
    const rect = canvas.getBoundingClientRect();
    if (!rect.width || !rect.height) return;
    ptr.tx = ((e.clientX - rect.left) / rect.width) * 2 - 1;
    ptr.ty = -(((e.clientY - rect.top) / rect.height) * 2 - 1);
    ptr.on = 1;
    ptr.idle = 0;
  };
  pointerTarget.addEventListener('pointermove', onPointerMove, { passive: true });

  const upload = (tex: WebGLTexture, unit: number, video: HTMLVideoElement) => {
    gl.activeTexture(gl.TEXTURE0 + unit);
    gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, video);
    gl.generateMipmap(gl.TEXTURE_2D);
  };

  let started = false;
  let visible = true;
  let raf = 0;
  let last = performance.now();
  const origin = last;
  let dpr = 1;
  let destroyed = false;

  const ensureCrossfadeVideo = () => {
    if (!opts.crossfade || vidB || destroyed) return;
    vidB = createVideo(opts.src, undefined, 'none');
    vidB.preload = 'auto';
    vidB.src = opts.src;
    vidB.playbackRate = opts.playbackRate;
    const syncAndPlay = () => {
      if (destroyed || !vidB) return;
      if (Number.isFinite(vidA.duration) && vidA.duration > 0) {
        vidB.currentTime = vidA.duration / 2;
      }
      vidBReady = true;
      if (!reduced && visible && !document.hidden) {
        vidB.play().catch(() => {});
      }
    };
    vidB.addEventListener('loadedmetadata', syncAndPlay, { once: true });
    vidB.load();
  };

  const syncPlaybackState = () => {
    if (destroyed) return;
    const shouldPlay = !reduced && visible && !document.hidden;
    if (shouldPlay) {
      if (started) vidA.play().catch(() => {});
      if (vidB && vidBReady) vidB.play().catch(() => {});
      if (!raf) {
        last = performance.now();
        raf = requestAnimationFrame(frame);
      }
    } else {
      vidA.pause();
      vidB?.pause();
      if (raf) {
        cancelAnimationFrame(raf);
        raf = 0;
      }
    }
  };

  const startPlayback = () => {
    if (started || destroyed) return;
    started = true;
    vidA.playbackRate = opts.playbackRate;
    if (!reduced && visible && !document.hidden) {
      vidA.play().catch(() => {});
    }
  };
  vidA.addEventListener('loadedmetadata', startPlayback, { once: true });
  vidA.addEventListener('loadeddata', ensureCrossfadeVideo, { once: true });
  vidA.load();
  if (vidA.readyState >= 1) startPlayback();
  if (vidA.readyState >= 2) ensureCrossfadeVideo();

  const resize = () => {
    dpr = Math.min(window.devicePixelRatio || 1, getDprCap());
    const rect = canvas.getBoundingClientRect();
    canvas.width = Math.max(2, Math.round(rect.width * dpr));
    canvas.height = Math.max(2, Math.round(rect.height * dpr));
    gl.viewport(0, 0, canvas.width, canvas.height);
  };
  const ro = new ResizeObserver(resize);
  ro.observe(canvas);
  resize();

  const io = new IntersectionObserver((entries) => {
    visible = entries[entries.length - 1]?.isIntersecting ?? true;
    syncPlaybackState();
  });
  io.observe(canvas);

  const onVisibilityChange = () => syncPlaybackState();
  document.addEventListener('visibilitychange', onVisibilityChange);

  const lensMap = { none: 0, style: 1, thermal: 2, invert: 3 } as const;
  const styleMap = { none: 0, halftone: 1, dither: 2, scan: 3 } as const;
  const set3 = (name: string, v: Vec3) => gl.uniform3f(loc(name), v[0], v[1], v[2]);

  function frame(now: number) {
    if (destroyed || !visible || document.hidden || !gl) {
      raf = 0;
      return;
    }
    raf = requestAnimationFrame(frame);
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;

    ptr.idle += dt;
    if (!reduced && ptr.idle > 3) {
      ptr.tx = Math.sin(now / 2600) * 0.5;
      ptr.ty = Math.sin(now / 3700 + 1.2) * 0.35;
      ptr.on = opts.lens === 'none' ? 0 : 1;
    }
    const ease = 1 - Math.exp(-5 * dt);
    ptr.x += (ptr.tx - ptr.x) * ease;
    ptr.y += (ptr.ty - ptr.y) * ease;

    if (vidA.readyState >= 2) upload(texA, 0, vidA);
    if (opts.crossfade && vidB && vidB.readyState >= 2) upload(texB, 1, vidB);

    let mix = 0;
    const dur = vidA.duration;
    if (opts.crossfade && vidB && vidBReady && Number.isFinite(dur) && dur > 0) {
      const wa = Math.pow(Math.sin(Math.PI * ((vidA.currentTime % dur) / dur)), 2);
      const wb = Math.pow(Math.sin(Math.PI * ((vidB.currentTime % dur) / dur)), 2);
      mix = wb / Math.max(1e-4, wa + wb);
    }

    gl.uniform2f(loc('uRes'), canvas.width, canvas.height);
    gl.uniform2f(loc('uVid'), vidA.videoWidth || 1920, vidA.videoHeight || 1080);
    gl.uniform2f(loc('uFocus'), opts.focus[0], opts.focus[1]);
    gl.uniform2f(loc('uPtr'), ptr.x, ptr.y);
    gl.uniform1f(loc('uZoom'), opts.zoom);
    gl.uniform1f(loc('uMix'), mix);
    gl.uniform1f(loc('uTime'), reduced ? 0 : (now - origin) / 1000);
    gl.uniform1f(loc('uDpr'), dpr);
    set3('uLift', opts.lift);
    set3('uGamma', opts.gamma);
    set3('uGain', opts.gain);
    const gm = opts.map;
    set3('uShadow', gm ? hexToRgb(gm.shadow) : [0, 0, 0]);
    set3('uMid', gm ? hexToRgb(gm.mid) : [0.5, 0.5, 0.5]);
    set3('uHigh', gm ? hexToRgb(gm.high) : [1, 1, 1]);
    set3('uHalCol', hexToRgb(opts.halationColor));
    gl.uniform1f(loc('uContrast'), opts.contrast);
    gl.uniform1f(loc('uSat'), opts.saturation);
    gl.uniform1f(loc('uMap'), gm ? gm.amount : 0);
    gl.uniform1f(loc('uGrain'), opts.grain);
    gl.uniform1f(loc('uGrainSize'), opts.grainSize);
    gl.uniform1f(loc('uHal'), opts.halation);
    gl.uniform1f(loc('uAb'), opts.aberration);
    gl.uniform1f(loc('uVig'), opts.vignette);
    gl.uniform1f(loc('uDepth'), opts.depth);
    gl.uniform1f(loc('uStyleMix'), opts.styleMix);
    gl.uniform1f(loc('uStyleScale'), opts.styleScale);
    gl.uniform1f(loc('uLensR'), opts.lensRadius);
    gl.uniform1f(loc('uPtrOn'), ptr.on);
    gl.uniform1i(loc('uStyle'), styleMap[opts.style]);
    gl.uniform1i(loc('uLens'), lensMap[opts.lens]);

    gl.drawArrays(gl.TRIANGLES, 0, 3);
  }

  if (visible && !document.hidden) {
    raf = requestAnimationFrame(frame);
  }

  return {
    video: vidA,
    webgl: true,
    set(partial) {
      opts = { ...opts, ...partial };
      if (partial.playbackRate) {
        vidA.playbackRate = partial.playbackRate;
        if (vidB) vidB.playbackRate = partial.playbackRate;
      }
    },
    destroy() {
      destroyed = true;
      if (raf) cancelAnimationFrame(raf);
      ro.disconnect();
      io.disconnect();
      document.removeEventListener('visibilitychange', onVisibilityChange);
      pointerTarget.removeEventListener('pointermove', onPointerMove);
      vidA.pause();
      vidA.removeAttribute('src');
      if (vidB) {
        vidB.pause();
        vidB.removeAttribute('src');
        vidB = null;
      }
    },
  };
}

function distFromViewport(el: HTMLElement): number {
  const r = el.getBoundingClientRect();
  if (r.bottom < 0) return -r.bottom;
  if (r.top > window.innerHeight) return r.top - window.innerHeight;
  return 0;
}

const activeSlots = new Set<SlotRecord>();

function disposeSlot(slot: SlotRecord) {
  slot.building = false;
  if (slot.cancelPending) {
    slot.cancelPending();
    slot.cancelPending = undefined;
  }
  if (slot.treated) {
    slot.treated.destroy();
    slot.treated = undefined;
  }
  if (slot.canvas) {
    slot.canvas.getContext('webgl2')?.getExtension('WEBGL_lose_context')?.loseContext();
    slot.canvas.remove();
    slot.canvas = undefined;
  }
  activeSlots.delete(slot);
}

function activateSlot(slot: SlotRecord) {
  if (slot.treated || slot.building || slot.cancelPending) return;
  // Defer WebGL2 context/shader compile off the critical first-paint turn.
  slot.cancelPending = scheduleIdle(() => {
    slot.cancelPending = undefined;
    if (slot.treated || slot.building) return;
    slot.building = true;
    while (activeSlots.size >= 2) {
      const farthest = [...activeSlots].sort((a, b) => b.dist() - a.dist())[0];
      if (!farthest) break;
      disposeSlot(farthest);
    }
    const canvas = document.createElement('canvas');
    canvas.className = 'stage';
    canvas.setAttribute('aria-hidden', 'true');
    slot.host.appendChild(canvas);
    slot.canvas = canvas;
    try {
      const handle = mountWebGLStage(canvas, { ...slot.opts(), pointerTarget: slot.section });
      if (!slot.building) {
        handle.destroy();
        return;
      }
      slot.treated = handle;
      activeSlots.add(slot);
      const markReady = () => canvas.classList.add('ready');
      if (handle.video.readyState >= 2) {
        markReady();
      } else {
        handle.video.addEventListener('loadeddata', markReady, { once: true });
      }
      slot.view?.(handle);
    } catch (err) {
      console.warn('Video stage unavailable; showing static poster.', err);
      canvas.remove();
    }
    slot.building = false;
  });
}

function registerSlot(
  host: HTMLElement | null,
  section: HTMLElement | null,
  opts: () => StageOptions,
  view?: (handle: TreatedHandle) => void,
  eagerPoster = false,
) {
  if (!host || !section) return;
  const record: SlotRecord = { host, section, opts, view, dist: () => distFromViewport(section) };
  if (eagerPoster) {
    host.style.setProperty('--poster', `url("${opts().poster}")`);
  } else {
    const posterObserver = new IntersectionObserver(
      (entries) => {
        if (entries[entries.length - 1]?.isIntersecting) {
          host.style.setProperty('--poster', `url("${opts().poster}")`);
          posterObserver.disconnect();
        }
      },
      { rootMargin: '200px 0px 200px 0px' },
    );
    posterObserver.observe(section);
  }

  const enter = new IntersectionObserver(
    (entries) => {
      if (entries[entries.length - 1]?.isIntersecting) activateSlot(record);
    },
    { rootMargin: '60% 0px 60% 0px' },
  );
  const exit = new IntersectionObserver(
    (entries) => {
      if (!entries[entries.length - 1]?.isIntersecting) disposeSlot(record);
    },
    { rootMargin: '160% 0px 160% 0px' },
  );
  enter.observe(section);
  exit.observe(section);
}

function initLensRing(hero: HTMLElement, radiusRatio: () => number) {
  const ring = hero.querySelector<HTMLElement>('.lens-ring');
  const lit = hero.querySelector<HTMLElement>('.giant .lit');
  const giant = hero.querySelector<HTMLElement>('.giant');
  if (!ring || !lit || !giant) return;

  const reduced = prefersReducedMotion();
  const state = { x: 0, y: 0, tx: 0, ty: 0, on: false, idle: 0 };

  hero.addEventListener(
    'pointermove',
    (e) => {
      const rect = hero.getBoundingClientRect();
      state.tx = ((e.clientX - rect.left) / rect.width) * 2 - 1;
      state.ty = -(((e.clientY - rect.top) / rect.height) * 2 - 1);
      state.on = true;
      state.idle = 0;
    },
    { passive: true },
  );

  let inView = true;
  let raf = 0;
  let last = performance.now();

  const tick = (now: number) => {
    if (!inView || document.hidden) {
      raf = 0;
      return;
    }
    raf = requestAnimationFrame(tick);
    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;

    state.idle += dt;
    if (!reduced && state.idle > 3) {
      state.tx = Math.sin(now / 2600) * 0.5;
      state.ty = Math.sin(now / 3700 + 1.2) * 0.35;
      state.on = true;
    } else if (reduced && !state.on) {
      state.tx = 0.28;
      state.ty = -0.18;
      state.on = true;
    }

    const ease = reduced ? 1 : 1 - Math.exp(-5 * dt);
    state.x += (state.tx - state.x) * ease;
    state.y += (state.ty - state.y) * ease;

    const w = hero.clientWidth;
    const h = hero.clientHeight;
    const px = (state.x * 0.5 + 0.5) * w;
    const py = (0.5 - state.y * 0.5) * h;
    const rad = radiusRatio() * h;

    ring.style.opacity = state.on ? '1' : '0';
    ring.style.width = ring.style.height = `${rad * 2}px`;
    ring.style.transform = `translate(${(px - rad).toFixed(1)}px, ${(py - rad).toFixed(1)}px)`;

    const gx = px - giant.offsetLeft;
    const gy = py - giant.offsetTop;
    lit.style.setProperty('--gx', `${gx.toFixed(1)}px`);
    lit.style.setProperty('--gy', `${gy.toFixed(1)}px`);
    lit.style.setProperty('--gr', `${rad.toFixed(1)}px`);
  };

  const syncLoop = () => {
    if (inView && !document.hidden) {
      if (!raf) {
        last = performance.now();
        raf = requestAnimationFrame(tick);
      }
    } else if (raf) {
      cancelAnimationFrame(raf);
      raf = 0;
    }
  };

  new IntersectionObserver((entries) => {
    inView = entries[entries.length - 1]?.isIntersecting ?? true;
    syncLoop();
  }).observe(hero);
  document.addEventListener('visibilitychange', syncLoop);
  syncLoop();
}

export function initVideoStages() {
  const hero = document.querySelector<HTMLElement>('.hero');
  const band = document.querySelector<HTMLElement>('.band');
  const docsCard = document.querySelector<HTMLElement>('.docs-card');
  const slot = (name: string) => document.querySelector<HTMLElement>(`[data-slot="${name}"]`);

  let heroHandle: TreatedHandle | undefined;
  registerSlot(slot('hero'), hero, heroOpts, (h) => {
    heroHandle = h;
  }, true);
  registerSlot(slot('band'), band, bandOpts, undefined, false);
  registerSlot(slot('docs'), docsCard, docsOpts, undefined, false);

  if (hero) {
    initLensRing(hero, () => (isMobile() ? 0.1 : 0.17));
  }

  let resizeTimer = 0;
  window.addEventListener('resize', () => {
    window.clearTimeout(resizeTimer);
    resizeTimer = window.setTimeout(() => {
      const next = heroOpts();
      heroHandle?.set({ focus: next.focus, zoom: next.zoom, lensRadius: next.lensRadius });
    }, 120);
  });
}
