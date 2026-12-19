/* Exact Wingspan WebGL2 vertex & fragment shaders:
 * - Dual-video half-duration crossfade
 * - Luminance-based pointer parallax depth
 * - Radial chromatic aberration
 * - Warm/blue highlight halation
 * - Lift / Gamma / Gain + Contrast + Saturation + 3-stop gradient map
 * - 45-degree rotated halftone dot-screen cursor lens
 * - Animated film grain (24 fps cadence) and vignette
 */

export const VERTEX_SHADER = `#version 300 es
in vec2 p;
out vec2 vUv;

void main() {
  vUv = p * 0.5 + 0.5;
  gl_Position = vec4(p, 0., 1.);
}
`;

export const FRAGMENT_SHADER = `#version 300 es
precision highp float;

in vec2 vUv;
out vec4 o;

uniform sampler2D uA, uB;
uniform vec2 uRes, uVid, uFocus, uPtr;
uniform float uZoom, uMix, uTime, uDpr;
uniform vec3 uLift, uGamma, uGain, uShadow, uMid, uHigh, uHalCol;
uniform float uContrast, uSat, uMap, uGrain, uGrainSize, uHal, uAb, uVig, uDepth, uStyleMix, uStyleScale, uLensR, uPtrOn;
uniform int uStyle, uLens;

vec3 src(vec2 uv, float lod) {
  return mix(textureLod(uA, uv, lod).rgb, textureLod(uB, uv, lod).rgb, uMix);
}

float lum(vec3 c) {
  return dot(c, vec3(.299, .587, .114));
}

float hash(vec2 p) {
  return fract(sin(dot(p, vec2(12.9898, 78.233))) * 43758.5453);
}

float bayer4(vec2 p) {
  int x = int(mod(p.x, 4.));
  int y = int(mod(p.y, 4.));
  int m[16] = int[16](0, 8, 2, 10, 12, 4, 14, 6, 3, 11, 1, 9, 15, 7, 13, 5);
  return float(m[y * 4 + x]) / 16.;
}

void main() {
  float ar = uRes.x / max(1., uRes.y);
  float vr = uVid.x / max(1., uVid.y);
  vec2 s = ar > vr ? vec2(1., vr / ar) : vec2(ar / vr, 1.);
  vec2 uv = (vUv - .5) * s / uZoom + uFocus;
  vec2 fc = vUv * uRes;

  // Pointer parallax using luminance as cheap depth
  float l0 = lum(src(uv, 1.));
  uv += uPtr * uDepth * (l0 - .35);

  // Radial chromatic aberration
  vec2 d = vUv - .5;
  vec2 ab = d * uAb * (.4 + dot(d, d) * 3.);
  vec3 c = vec3(src(uv + ab, 0.).r, src(uv, 0.).g, src(uv - ab, 0.).b);

  // Halation: blurred highlights bloom
  if (uHal > 0.001) {
    vec3 b = src(uv, 4.) * .5 + src(uv, 6.) * .5;
    float h = max(lum(b) - .42, 0.);
    c += uHalCol * h * uHal * 1.6;
  }

  // Cursor lens mask
  float lens = 0.;
  if (uLens > 0 && uPtrOn > 0.) {
    vec2 q = vUv - (uPtr * .5 + .5);
    q.x *= ar;
    float dd = length(q);
    lens = smoothstep(uLensR, uLensR * .72, dd);
  }

  // Colour grade & 3-stop gradient map
  c = pow(max(c + uLift, 0.), 1. / max(uGamma, .001)) * uGain;
  c = (c - .5) * uContrast + .5;
  float L = lum(c);
  c = mix(vec3(L), c, uSat);
  if (uMap > 0.) {
    vec3 gm = L < .5 ? mix(uShadow, uMid, L * 2.) : mix(uMid, uHigh, (L - .5) * 2.);
    c = mix(c, gm, uMap);
  }

  // Halftone / dither / scanline style layer inside lens
  float sm = uStyleMix;
  int st = uStyle;
  if (uLens == 1) {
    sm = mix(sm, 1., lens);
    if (st == 0) st = 1;
  }
  if (st != 0 && sm > 0.001) {
    float cell = max(2., uStyleScale * uDpr);
    float Ls = lum(c);
    vec3 sc = c;
    if (st == 1) {
      vec2 g = fc / cell;
      vec2 f = mat2(.7071, -.7071, .7071, .7071) * (fract(mat2(.7071, .7071, -.7071, .7071) * g) - .5);
      float r = sqrt(max(Ls, 0.)) * .72;
      float dot_ = smoothstep(r + .08, r - .08, length(f));
      sc = mix(uShadow * .6, uHigh, dot_);
    } else if (st == 2) {
      float t = bayer4(floor(fc / max(1., cell * .5)));
      float q = floor(Ls * 4. + t) / 3.;
      sc = mix(uShadow * .6, uHigh, clamp(q, 0., 1.));
    } else {
      float sl = .86 + .14 * sin(fc.y * 3.14159 / max(1., uDpr * 1.5));
      sc = c * sl;
    }
    c = mix(c, sc, sm);
  }

  if (uLens > 0) {
    float rim = smoothstep(.0, .012, lens) * (1. - smoothstep(.012, .05, lens));
    c += rim * .12;
  }

  // Luminance-weighted film grain
  float gs = max(1., uGrainSize * uDpr);
  float n = hash(floor(fc / gs) + floor(uTime * 24.) * 17.31) - .5;
  float Lg = lum(c);
  c += n * uGrain * (.4 + 1.2 * (1. - abs(Lg - .5) * 2.));

  // Vignette
  float v = smoothstep(.95, .25, length(d) * 1.15);
  c *= mix(1., v, uVig);

  o = vec4(c, 1.);
}
`;
