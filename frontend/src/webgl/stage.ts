import { LANDING_MEDIA } from '../config/landingData';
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
  cachedDist: number;
  building?: boolean;
  cancelPending?: () => void;
  treated?: TreatedHandle;
  canvas?: HTMLCanvasElement;
}

interface LensBridge {
  update: (pxNorm: number, pyNorm: number, on: boolean) => void;
  destroy: () => void;
}

const CROSSFADE_SEC = 0.55;

function hexToRgb(hex: string): Vec3 {
  const clean = hex.replace('#', '');
  const full = clean.length === 3 ? clean.split('').map((c) => c + c).join('') : clean;
  const num = Number.parseInt(full, 16);
  return [((num >> 16) & 255) / 255, ((num >> 8) & 255) / 255, (num & 255) / 255];
}

function prefersReducedMotion(): boolean {
  return window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

function hasFinePointer(): boolean {
  return window.matchMedia('(hover: hover) and (pointer: fine)').matches;
}

function saveDataEnabled(): boolean {
  const conn = (navigator as Navigator & { connection?: { saveData?: boolean } }).connection;
  return Boolean(conn?.saveData);
}

function getDprCap(): number {
  const isTouch = !hasFinePointer() || navigator.maxTouchPoints > 0;
  return isTouch ? 1.5 : 2;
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

function heroOpts(isNarrow: boolean, src: string, poster: string): StageOptions {
  return {
    ...PRESET_WARM_FILM,
    src,
    poster,
    focus: isNarrow ? [0.56, 0.6] : [0.5, 0.5],
    zoom: isNarrow ? 1.3 : 1.1,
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
    lens: hasFinePointer() ? 'style' : 'none',
    lensRadius: isNarrow ? 0.1 : 0.17,
    style: 'none',
    styleMix: 0,
    styleScale: 6,
  };
}

function bandOpts(isNarrow: boolean, src: string, poster: string): StageOptions {
  return {
    ...PRESET_NOIR_TECH,
    src,
    poster,
    focus: isNarrow ? [0.45, 0.5] : [0.37, 0.5],
    zoom: isNarrow ? 1 : 1.4,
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
    lens: hasFinePointer() ? 'style' : 'none',
    lensRadius: isNarrow ? 0.1 : 0.2,
    style: 'none',
    styleMix: 0,
    styleScale: 6,
  };
}

function docsOpts(isNarrow: boolean, src: string, poster: string): StageOptions {
  return {
    ...PRESET_WARM_FILM,
    src,
    poster,
    focus: isNarrow ? [0.6, 0.5] : [0.55, 0.5],
    zoom: isNarrow ? 1 : 1.25,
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
    lens: hasFinePointer() ? 'style' : 'none',
    lensRadius: 0.22,
    style: 'none',
    styleMix: 0,
    styleScale: 6,
  };
}

function createSingleVideo(src: string, poster: string, useNativeLoop: boolean): HTMLVideoElement {
  const video = document.createElement('video');
  video.muted = true;
  video.loop = useNativeLoop;
  video.playsInline = true;
  video.preload = 'auto';
  video.crossOrigin = 'anonymous';
  video.setAttribute('muted', '');
  video.setAttribute('playsinline', '');
  if (poster) video.poster = poster;
  video.src = src;
  return video;
}

function createLensBridge(hero: HTMLElement, radiusRatio: () => number): LensBridge | null {
  if (!hasFinePointer()) return null;
  const ring = hero.querySelector<HTMLElement>('.lens-ring');
  const lit = hero.querySelector<HTMLElement>('.giant .lit');
  const giant = hero.querySelector<HTMLElement>('.giant');
  if (!ring || !lit || !giant) return null;

  let cachedW = 0;
  let cachedH = 0;
  let cachedGiantX = 0;
  let cachedGiantY = 0;

  // Measure geometry strictly inside ResizeObserver (never inside rAF or pointermove)
  const measure = () => {
    cachedW = hero.clientWidth;
    cachedH = hero.clientHeight;
    cachedGiantX = giant.offsetLeft;
    cachedGiantY = giant.offsetTop;
  };
  const ro = new ResizeObserver(measure);
  ro.observe(hero);
  measure();

  return {
    update(pxNorm: number, pyNorm: number, on: boolean) {
      if (!cachedW || !cachedH) return;
      const px = (pxNorm * 0.5 + 0.5) * cachedW;
      const py = (0.5 - pyNorm * 0.5) * cachedH;
      const rad = radiusRatio() * cachedH;
      const size = `${(rad * 2).toFixed(1)}px`;

      ring.style.opacity = on ? '1' : '0';
      if (ring.style.width !== size) {
        ring.style.width = size;
        ring.style.height = size;
      }
      ring.style.transform = `translate3d(${(px - rad).toFixed(1)}px, ${(py - rad).toFixed(1)}px, 0)`;

      // Scoped strictly to .giant .lit (never :root, html, or body)
      lit.style.setProperty('--gx', `${(px - cachedGiantX).toFixed(1)}px`);
      lit.style.setProperty('--gy', `${(py - cachedGiantY).toFixed(1)}px`);
      lit.style.setProperty('--gr', `${rad.toFixed(1)}px`);
    },
    destroy() {
      ro.disconnect();
    },
  };
}

function mountWebGLStage(
  canvas: HTMLCanvasElement,
  initial: StageOptions,
  lensBridge: LensBridge | null,
): TreatedHandle {
  const reduced = prefersReducedMotion();
  let opts: StageOptions = { ...initial };
  const pointerTarget = opts.pointerTarget ?? canvas.parentElement ?? canvas;

  const gl = canvas.getContext('webgl2', {
    antialias: false,
    alpha: false,
    powerPreference: 'high-performance',
  });

  if (!gl) {
    const fallback = createSingleVideo(opts.src, opts.poster, true);
    fallback.className = 'stage-fallback';
    fallback.style.filter = 'contrast(1.08) saturate(0.95) brightness(1.05)';
    canvas.replaceWith(fallback);
    fallback.addEventListener('loadeddata', () => fallback.classList.add('ready'), { once: true });
    if (!reduced) {
      fallback.play().catch(() => {});
    }
    return {
      video: fallback,
      webgl: false,
      set() {},
      destroy() {
        fallback.pause();
        fallback.removeAttribute('src');
        fallback.load();
        fallback.remove();
      },
    };
  }

  // Strictly ONE <video> element per slot: loop seamlessly via GPU snapshot texture (uB)
  const video = createSingleVideo(opts.src, opts.poster, !opts.crossfade);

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

  const liveTex = makeTex(0);
  const snapTex = makeTex(1);
  gl.uniform1i(loc('uA'), 0);
  gl.uniform1i(loc('uB'), 1);

  const lensMap = { none: 0, style: 1, thermal: 2, invert: 3 } as const;
  const styleMap = { none: 0, halftone: 1, dither: 2, scan: 3 } as const;
  const set3 = (name: string, v: Vec3) => gl.uniform3f(loc(name), v[0], v[1], v[2]);

  const applyStaticUniforms = () => {
    const gm = opts.map;
    set3('uLift', opts.lift);
    set3('uGamma', opts.gamma);
    set3('uGain', opts.gain);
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
    gl.uniform2f(loc('uFocus'), opts.focus[0], opts.focus[1]);
    gl.uniform1f(loc('uZoom'), opts.zoom);
    gl.uniform1i(loc('uStyle'), styleMap[opts.style]);
    gl.uniform1i(loc('uLens'), lensMap[opts.lens]);
  };
  applyStaticUniforms();

  const upload = (tex: WebGLTexture, unit: number) => {
    gl.activeTexture(gl.TEXTURE0 + unit);
    gl.bindTexture(gl.TEXTURE_2D, tex);
    gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, video);
    gl.generateMipmap(gl.TEXTURE_2D);
  };

  // Cached rect invalidated on resize or scroll (never queried inside rAF)
  let rectLeft = 0;
  let rectTop = 0;
  let rectW = 0;
  let rectH = 0;
  let rectDirty = true;
  let dpr = 1;

  const refreshRect = () => {
    const rect = canvas.getBoundingClientRect();
    rectLeft = rect.left;
    rectTop = rect.top;
    rectW = rect.width;
    rectH = rect.height;
    rectDirty = false;
  };

  const ptr = { x: 0, y: 0, tx: 0, ty: 0, on: 0 };
  let pointerMoving = false;
  let visible = true;
  let destroyed = false;
  let started = false;
  let raf = 0;
  let last = performance.now();
  const origin = last;

  // Seamless single-video loop crossfade state
  let crossfadeStart = 0;
  let isCrossfading = false;

  const ensureLoop = () => {
    if (destroyed || !visible || document.hidden || raf) return;
    last = performance.now();
    raf = requestAnimationFrame(frame);
  };

  const onPointerMove = (e: PointerEvent) => {
    if (!hasFinePointer()) return;
    if (rectDirty) refreshRect();
    if (!rectW || !rectH) return;
    ptr.tx = ((e.clientX - rectLeft) / rectW) * 2 - 1;
    ptr.ty = -(((e.clientY - rectTop) / rectH) * 2 - 1);
    ptr.on = 1;
    pointerMoving = true;
    ensureLoop();
  };

  const onPointerLeave = () => {
    if (!hasFinePointer()) return;
    ptr.on = 0;
    lensBridge?.update(ptr.x, ptr.y, false);
  };

  const onScroll = () => {
    rectDirty = true;
  };

  if (hasFinePointer()) {
    pointerTarget.addEventListener('pointermove', onPointerMove, { passive: true });
    pointerTarget.addEventListener('pointerleave', onPointerLeave, { passive: true });
    window.addEventListener('scroll', onScroll, { passive: true });
  }

  const syncPlaybackState = () => {
    if (destroyed) return;
    const shouldPlay = !reduced && visible && !document.hidden;
    if (shouldPlay) {
      if (started) video.play().catch(() => {});
      ensureLoop();
    } else {
      video.pause();
      if (raf) {
        cancelAnimationFrame(raf);
        raf = 0;
      }
    }
  };

  const startPlayback = () => {
    if (started || destroyed) return;
    started = true;
    video.playbackRate = opts.playbackRate;
    if (!reduced && visible && !document.hidden) {
      video.play().catch(() => {});
      ensureLoop();
    }
  };

  const onEnded = () => {
    if (destroyed || reduced) return;
    video.currentTime = 0;
    if (visible && !document.hidden) {
      video.play().catch(() => {});
    }
  };

  video.addEventListener('loadedmetadata', startPlayback, { once: true });
  video.addEventListener('ended', onEnded);
  video.load();
  if (video.readyState >= 1) startPlayback();

  const resize = () => {
    dpr = Math.min(window.devicePixelRatio || 1, getDprCap());
    const rect = canvas.getBoundingClientRect();
    rectLeft = rect.left;
    rectTop = rect.top;
    rectW = rect.width;
    rectH = rect.height;
    rectDirty = false;
    canvas.width = Math.max(2, Math.round(rectW * dpr));
    canvas.height = Math.max(2, Math.round(rectH * dpr));
    gl.viewport(0, 0, canvas.width, canvas.height);
    gl.uniform2f(loc('uRes'), canvas.width, canvas.height);
    gl.uniform1f(loc('uDpr'), dpr);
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

  function frame(now: number) {
    raf = 0;
    if (destroyed || !visible || document.hidden || !gl) return;

    const dt = Math.min(0.05, (now - last) / 1000);
    last = now;

    if (pointerMoving) {
      const ease = 1 - Math.exp(-8 * dt);
      ptr.x += (ptr.tx - ptr.x) * ease;
      ptr.y += (ptr.ty - ptr.y) * ease;
      if (Math.abs(ptr.tx - ptr.x) < 0.001 && Math.abs(ptr.ty - ptr.y) < 0.001) {
        ptr.x = ptr.tx;
        ptr.y = ptr.ty;
        pointerMoving = false;
      }
    }

    const videoActive = !reduced && !video.paused && video.readyState >= 2;
    let mix = 0;

    if (video.readyState >= 2) {
      const dur = video.duration;
      if (
        opts.crossfade &&
        videoActive &&
        !isCrossfading &&
        Number.isFinite(dur) &&
        dur > CROSSFADE_SEC * 2 &&
        dur - video.currentTime <= CROSSFADE_SEC
      ) {
        // Capture ending frame into snapTex and rewind the single <video> element
        upload(snapTex, 1);
        isCrossfading = true;
        crossfadeStart = now;
        video.currentTime = 0;
        video.play().catch(() => {});
      }

      if (isCrossfading) {
        const t = Math.min(1, (now - crossfadeStart) / (CROSSFADE_SEC * 1000));
        const smooth = t * t * (3 - 2 * t);
        mix = 1 - smooth;
        if (t >= 1) {
          isCrossfading = false;
          mix = 0;
        }
      }

      upload(liveTex, 0);
    }

    gl.uniform2f(loc('uVid'), video.videoWidth || 1600, video.videoHeight || 900);
    gl.uniform2f(loc('uPtr'), ptr.x, ptr.y);
    gl.uniform1f(loc('uMix'), mix);
    gl.uniform1f(loc('uTime'), reduced ? 0 : (now - origin) / 1000);
    gl.uniform1f(loc('uPtrOn'), ptr.on);
    gl.drawArrays(gl.TRIANGLES, 0, 3);

    if (lensBridge && (pointerMoving || ptr.on === 1)) {
      lensBridge.update(ptr.x, ptr.y, ptr.on === 1);
    }

    // Stop rAF completely when pointer is settled and video is not actively advancing
    if (videoActive || pointerMoving || isCrossfading) {
      raf = requestAnimationFrame(frame);
    }
  }

  return {
    video,
    webgl: true,
    set(partial) {
      opts = { ...opts, ...partial };
      applyStaticUniforms();
      if (partial.playbackRate) {
        video.playbackRate = partial.playbackRate;
      }
      ensureLoop();
    },
    destroy() {
      destroyed = true;
      if (raf) cancelAnimationFrame(raf);
      ro.disconnect();
      io.disconnect();
      document.removeEventListener('visibilitychange', onVisibilityChange);
      if (hasFinePointer()) {
        pointerTarget.removeEventListener('pointermove', onPointerMove);
        pointerTarget.removeEventListener('pointerleave', onPointerLeave);
        window.removeEventListener('scroll', onScroll);
      }
      video.removeEventListener('ended', onEnded);
      video.pause();
      video.removeAttribute('src');
      video.load();
    },
  };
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

function scheduleIdle(fn: () => void, timeoutMs = 900): () => void {
  const win = window as Window & {
    requestIdleCallback?: (cb: () => void, opts?: { timeout: number }) => number;
    cancelIdleCallback?: (id: number) => void;
  };
  let cancelled = false;
  let idleId = 0;
  let timerId = 0;
  if (typeof win.requestIdleCallback === 'function') {
    idleId = win.requestIdleCallback(
      () => {
        if (!cancelled) fn();
      },
      { timeout: timeoutMs },
    );
  } else {
    timerId = window.setTimeout(() => {
      if (!cancelled) fn();
    }, 180);
  }
  return () => {
    cancelled = true;
    if (idleId && typeof win.cancelIdleCallback === 'function') {
      win.cancelIdleCallback(idleId);
    }
    if (timerId) window.clearTimeout(timerId);
  };
}

function mountLazyPoster(host: HTMLElement, posterSrc: string) {
  if (!posterSrc || host.querySelector('img.stage-poster')) return;
  const img = document.createElement('img');
  img.className = 'stage-poster';
  img.src = posterSrc;
  img.alt = '';
  img.loading = 'lazy';
  img.decoding = 'async';
  img.setAttribute('aria-hidden', 'true');
  host.appendChild(img);
}

function activateSlot(slot: SlotRecord, heroLensBridge: LensBridge | null) {
  if (slot.treated || slot.building || slot.cancelPending) return;
  if (prefersReducedMotion() || saveDataEnabled()) return;

  slot.cancelPending = scheduleIdle(() => {
    slot.cancelPending = undefined;
    if (slot.treated || slot.building) return;
    slot.building = true;
    while (activeSlots.size >= 2) {
      const farthest = [...activeSlots].sort((a, b) => b.cachedDist - a.cachedDist)[0];
      if (!farthest) break;
      disposeSlot(farthest);
    }
    const canvas = document.createElement('canvas');
    canvas.className = 'stage';
    canvas.setAttribute('aria-hidden', 'true');
    slot.host.appendChild(canvas);
    slot.canvas = canvas;
    try {
      const handle = mountWebGLStage(
        canvas,
        { ...slot.opts(), pointerTarget: slot.section },
        heroLensBridge,
      );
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
  view: ((handle: TreatedHandle) => void) | undefined,
  eagerPoster: boolean,
  heroLensBridge: LensBridge | null,
) {
  if (!host || !section) return;
  const posterSrc = host.dataset.posterSrc || opts().poster;
  const record: SlotRecord = { host, section, opts, view, cachedDist: eagerPoster ? 0 : 9999 };

  if (!eagerPoster) {
    const posterObserver = new IntersectionObserver(
      (entries) => {
        if (entries[entries.length - 1]?.isIntersecting) {
          mountLazyPoster(host, posterSrc);
          posterObserver.disconnect();
        }
      },
      { rootMargin: '200px 0px 200px 0px' },
    );
    posterObserver.observe(section);
  }

  const enter = new IntersectionObserver(
    (entries) => {
      const entry = entries[entries.length - 1];
      if (!entry) return;
      record.cachedDist = entry.isIntersecting ? 0 : Math.abs(entry.boundingClientRect.top);
      if (entry.isIntersecting) activateSlot(record, heroLensBridge);
    },
    { rootMargin: '200px 0px 200px 0px' },
  );
  const exit = new IntersectionObserver(
    (entries) => {
      const entry = entries[entries.length - 1];
      if (entry && !entry.isIntersecting) {
        record.cachedDist = Math.abs(entry.boundingClientRect.top);
        disposeSlot(record);
      }
    },
    { rootMargin: '160% 0px 160% 0px' },
  );
  enter.observe(section);
  exit.observe(section);
}

export function initVideoStages() {
  if (prefersReducedMotion() || saveDataEnabled()) {
    return;
  }

  const hero = document.querySelector<HTMLElement>('.hero');
  const band = document.querySelector<HTMLElement>('.band');
  const docsCard = document.querySelector<HTMLElement>('.docs-card');
  const slot = (name: string) => document.querySelector<HTMLElement>(`[data-slot="${name}"]`);

  const heroSlot = slot('hero');
  const bandSlot = slot('band');
  const docsSlot = slot('docs');

  let isNarrow = window.innerWidth < 720;
  let heroHandle: TreatedHandle | undefined;
  const heroLensBridge =
    hero && hasFinePointer() ? createLensBridge(hero, () => (isNarrow ? 0.1 : 0.17)) : null;

  registerSlot(
    heroSlot,
    hero,
    () =>
      heroOpts(
        isNarrow,
        heroSlot?.dataset.videoSrc || LANDING_MEDIA.heroVideo,
        heroSlot?.dataset.posterSrc || LANDING_MEDIA.heroPoster,
      ),
    (h) => {
      heroHandle = h;
    },
    true,
    heroLensBridge,
  );
  registerSlot(
    bandSlot,
    band,
    () =>
      bandOpts(
        isNarrow,
        bandSlot?.dataset.videoSrc || LANDING_MEDIA.bandVideo,
        bandSlot?.dataset.posterSrc || LANDING_MEDIA.bandPoster,
      ),
    undefined,
    false,
    null,
  );
  registerSlot(
    docsSlot,
    docsCard,
    () =>
      docsOpts(
        isNarrow,
        docsSlot?.dataset.videoSrc || LANDING_MEDIA.docsVideo,
        docsSlot?.dataset.posterSrc || LANDING_MEDIA.docsPoster,
      ),
    undefined,
    false,
    null,
  );

  let resizeTimer = 0;
  window.addEventListener(
    'resize',
    () => {
      window.clearTimeout(resizeTimer);
      resizeTimer = window.setTimeout(() => {
        isNarrow = window.innerWidth < 720;
        const next = heroOpts(
          isNarrow,
          heroSlot?.dataset.videoSrc || LANDING_MEDIA.heroVideo,
          heroSlot?.dataset.posterSrc || LANDING_MEDIA.heroPoster,
        );
        heroHandle?.set({ focus: next.focus, zoom: next.zoom, lensRadius: next.lensRadius });
      }, 120);
    },
    { passive: true },
  );
}
