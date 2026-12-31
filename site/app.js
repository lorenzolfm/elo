const root = document.documentElement;
const stillness = matchMedia("(prefers-reduced-motion: reduce)");
const canvas = document.querySelector(".chain");
const wordmark = document.querySelector(".hero .wordmark");
const wordmarkHole = document.querySelector(".hero .wordmark .hole");
const smallHeight = document.querySelector(".top .height");
const topBar = document.querySelector(".top");
const counters = [...document.querySelectorAll(".count")];
const countsWritten = counters.map((number) => number.textContent);
const sections = [...document.querySelectorAll("[data-field]")];
const stages = [...document.querySelectorAll(".stage")];

const WIRE = 1;
const BEND = 2.18;
const STRAIGHT = 1.95;
const PITCH = 2 * (STRAIGHT + BEND - WIRE);
const RADIANS = Math.PI / 180;
const CAMERA = 2.1;
const CHAIN_RISE = 0.33;
const CAPTION_GAP = 0.005;
const LINK_REACH = BEND + WIRE;
const STATUS_GAP = 12;
const STATUS_R_MIN = 0.022;
const STATUS_PARK_MARGIN = 0.25;
const BLOCKS_GAP = 16;
const BLOCKS_R_MIN = 0.022;
const KEYLINE_PORTRAIT = 2.4;
const KEYLINE_WIDE = 4;
const FOCUS_GAP = 40;
const LOWEST = -1.06;
const DEPTH = 0;
const SHADE = 1;
const KEYLINE = 2;

const BAD = 86;
const TORN = 141;
const UNBUILT = 214;
const TIP = 231;

const inks = {
  orange: ["#f7931a", "#0c0c0e", "#1540e8", "#ffffff", "#ffffff"],
  white: ["#ffffff", "#0c0c0e", "#1540e8", "#c9d4f7", "#ffffff"],
  blue: ["#1540e8", "#0c0c0e", "#f7931a", "#ffffff", "#ffffff"],
  black: ["#0c0c0e", "#0c0c0e", "#0c0c0e", "#3b3b43", "#ffffff"],
};
const badInk = ["#ffffff", "#0c0c0e", "#f7931a", "#ffd9a8", "#ffffff"];

const wide = {
  start: [
    { at: 0, hole: 1, r: 0.031, tilt: 74, roll: 10, twist: 28, pull: 0 },
    { at: 1, hole: 1, r: 0.031, tilt: 74, roll: 10, twist: 70, pull: 5 },
  ],
  headers: [
    { at: 0, x: 0.58, y: 0, r: 0.075, tilt: 8, roll: 14, twist: 60, pull: 11 },
    { at: 0.5, x: 0.6, y: 0, r: 0.066, tilt: 8, roll: 14, twist: 150, pull: 28 },
    { at: 1, x: 0.6, y: 0, r: 0.075, tilt: 8, roll: 14, twist: 230, pull: 44 },
  ],
  blocks: [
    { at: 0, x: -0.62, y: 0, r: 0.15, tilt: 14, roll: -14, twist: 300, pull: 52, clearRight: 1 },
    { at: 0.5, x: -0.6, y: 0, r: 0.16, tilt: 6, roll: -8, twist: 372, pull: 62, clearRight: 1 },
    { at: 1, x: -0.62, y: 0, r: 0.15, tilt: -10, roll: -14, twist: 440, pull: 73, clearRight: 1 },
  ],
  broken: [
    { at: 0, x: 0.6, y: 0.1, r: 0.084, tilt: 0, roll: 12, twist: 470, pull: 82 },
    { at: 0.28, x: 0.6, y: 0, r: 0.092, tilt: 0, roll: 12, twist: 490, pull: 86 },
    { at: 0.7, x: 0.6, y: 0, r: 0.092, tilt: 0, roll: 12, twist: 500, pull: 86.5 },
    { at: 1, x: 0.6, y: 0, r: 0.084, tilt: 0, roll: 12, twist: 530, pull: 91 },
  ],
  limits: [
    { at: 0, x: 0, y: -0.7, r: 0.088, tilt: 0, roll: 86, twist: 570, pull: 99, under: 1 },
    { at: 1, x: 0, y: -0.7, r: 0.088, tilt: 0, roll: 94, twist: 700, pull: 126, under: 1 },
  ],
  plug: [
    { at: 0, x: 0.54, y: 0.12, r: 0.064, tilt: 6, roll: 0, twist: 745, pull: 136 },
    { at: 0.38, x: 0.54, y: 0.12, r: 0.064, tilt: 6, roll: 0, twist: 752, pull: 140 },
    { at: 0.74, x: 0.54, y: 0.12, r: 0.064, tilt: 6, roll: 0, twist: 756, pull: 140 },
    { at: 1, x: 0.54, y: 0.12, r: 0.064, tilt: 6, roll: 0, twist: 770, pull: 146 },
  ],
  code: [
    { at: 0, x: 0.62, y: 0, r: 0.048, tilt: 0, roll: 0, twist: 840, pull: 160 },
    { at: 0.45, x: 0.62, y: 0, r: 0.048, tilt: 0, roll: 0, twist: 860, pull: 172 },
    { at: 1, x: 0.62, y: 0, r: 0.048, tilt: 0, roll: 0, twist: 890, pull: 188 },
  ],
  status: [
    { at: 0, x: 0, y: -0.05, r: 0.06, tilt: 0, roll: 90, twist: 930, pull: 209, between: 1 },
    { at: 0.6, x: 0, y: -0.05, r: 0.06, tilt: 0, roll: 90, twist: 955, pull: 214.4, between: 1 },
    { at: 1, x: 0, y: -0.05, r: 0.06, tilt: 0, roll: 90, twist: 960, pull: 215, between: 1 },
  ],
  install: [
    { at: 0, x: 0.68, y: 0.05, r: 0.078, tilt: 0, roll: 6, twist: 1025, pull: 230.4 },
    { at: 1, x: 0.68, y: 0.05, r: 0.078, tilt: 0, roll: 3, twist: 1045, pull: 232.1 },
  ],
};

const tall = {
  start: { r: 0.0145, tilt: 70, roll: 24 },
  headers: { x: 0.1, y: 0.44, r: 0.036, tilt: 0, roll: 74 },
  blocks: { x: 0, y: 0.5, r: 0.062, tilt: 0, roll: -72 },
  broken: { x: 0, y: 0.42, r: 0.043, tilt: 0, roll: 70 },
  limits: { x: 0, y: -0.52, r: 0.05, tilt: 0 },
  plug: { x: 0.1, y: 0.46, r: 0.043, tilt: 0, roll: 64 },
  code: { x: 0, y: 0.62, r: 0.022, tilt: 0, roll: 90 },
  status: { x: 0, y: 0.08, r: 0.042, tilt: 0, roll: 90 },
  install: { x: -0.24, y: 0.5, r: 0.046, tilt: 0, roll: 66, twist: 1025, pull: 230.7, ride: 1 },
};

const low = {
  limits: { r: 0.08 },
  status: { r: 0.048, y: 0.02 },
};

const lowTall = {
  headers: { y: 0.62, r: 0.034 },
  blocks: { y: 0.76, r: 0.054 },
  broken: { y: 0.72, r: 0.037 },
  limits: { y: -0.62, r: 0.045 },
  plug: { y: 0.74, r: 0.036 },
  status: { y: 0.0, r: 0.028 },
};

const clamp = (value, low = 0, high = 1) => Math.min(high, Math.max(low, value));
const ease = (value) => value * value * (3 - 2 * value);
const ramp = (value, from, to) => ease(clamp((value - from) / (to - from)));
const mix = (a, b, t) => a + (b - a) * t;
const grouped = new Intl.NumberFormat("en-US");
const rgb = (hex) => [1, 3, 5].map((at) => parseInt(hex.slice(at, at + 2), 16) / 255);
const palette = (names) => new Float32Array(names.flatMap(rgb));
const palettes = Object.fromEntries(Object.entries(inks).map(([name, list]) => [name, palette(list)]));
const badPalette = palette(badInk);

const vertexSource = `#version 300 es
precision highp float;
in vec3 position;
in vec3 normal;
uniform vec3 uTurn;
uniform vec4 uFly;
uniform vec3 uFlyMove;
uniform mat3 uView;
uniform vec4 uPlace;
uniform vec2 uScreen;
uniform float uSwell;
out vec3 vChain;
out vec3 vNormal;
out vec3 vLocal;
vec3 spin(vec3 p, vec4 q) { return p + 2.0 * cross(q.xyz, cross(q.xyz, p) + q.w * p); }
void main() {
  vec3 p = position + normal * uSwell;
  vec3 n = normal;
  vLocal = position;
  p = spin(p, uFly) + uFlyMove;
  n = spin(n, uFly);
  p = vec3(p.x * uTurn.x + p.z * uTurn.y, p.y, p.z * uTurn.x - p.x * uTurn.y);
  n = vec3(n.x * uTurn.x + n.z * uTurn.y, n.y, n.z * uTurn.x - n.x * uTurn.y);
  p.y += uTurn.z;
  vChain = p;
  vNormal = n;
  vec3 v = uView * p * uPlace.z;
  float w = uPlace.w - v.z;
  vec2 at = uPlace.xy * w + v.xy * uPlace.w;
  gl_Position = vec4(at.x * 2.0 * uScreen.y / uScreen.x, at.y * 2.0, w - 0.2, w);
}`;

const fragmentSource = (cut) => `#version 300 es
${cut ? "#define CUT" : ""}
precision highp float;
in vec3 vChain;
in vec3 vNormal;
in vec3 vLocal;
uniform vec3 uLight;
uniform vec3 uEye;
uniform float uOffset;
uniform vec3 uInk[15];
uniform vec3 uBad[5];
uniform vec2 uEdges;
uniform vec3 uGhost;
uniform float uProof;
uniform float uUnbuilt;
uniform float uIsBad;
uniform float uKey;
uniform float uShade;
uniform float uCut;
uniform vec2 uRange;
out vec4 color;
float link(vec3 p) {
  vec3 q = vec3(p.x, max(abs(p.y) - ${STRAIGHT.toFixed(3)}, 0.0), p.z);
  return length(vec2(length(q.xy) - ${BEND.toFixed(3)}, q.z)) - ${WIRE.toFixed(3)};
}
float chain(vec3 p) {
  p.y -= uOffset;
  float span = ${(2 * PITCH).toFixed(4)};
  float even = clamp(round(p.y / span) * span, uRange.x, uRange.y);
  float odd = clamp(round((p.y - span * 0.5) / span) * span + span * 0.5, uRange.x, uRange.y);
  return min(link(vec3(p.x, p.y - even, p.z)), link(vec3(p.z, p.y - odd, -p.x)));
}
float sunlit(vec3 p, vec3 n) {
  float t = 0.12;
  float lit = 1.0;
  p += n * 0.05;
  for (int i = 0; i < 18; i++) {
    vec3 at = p + uLight * t;
    if (dot(at.xz, at.xz) > 10.5 && dot(at.xz, uLight.xz) > 0.0) break;
    float d = chain(at);
    lit = min(lit, 34.0 * d / t);
    t += clamp(d, 0.06, 1.2);
    if (lit < 0.01 || t > 9.0) break;
  }
  return clamp(lit, 0.0, 1.0);
}
float band(float x, float at) {
  float w = max(fwidth(x), 0.0005) * 0.75;
  return smoothstep(at - w, at + w, x);
}
void main() {
#ifdef CUT
  {
    float jag = 0.34 * abs(fract(vLocal.x * 0.9 + 0.25) - 0.5) * 4.0 - 0.34 + 0.16 * sin(vLocal.z * 5.0 + vLocal.x * 2.0);
    if ((vLocal.y - jag) * uCut < 0.0) discard;
  }
#endif
  float y = gl_FragCoord.y;
  int field = y > uEdges.x ? 0 : (y > uEdges.y ? 1 : 2);
  int at = field * 5;
  vec3 ground = uInk[at];
  vec3 dark = uInk[at + 1];
  vec3 middle = uInk[at + 2];
  vec3 pale = uInk[at + 3];
  vec3 bright = uInk[at + 4];
  if (uIsBad > 0.5) { middle = uBad[2]; pale = uBad[3]; }
  float ghostly = uGhost[field];
  float ghost = ghostly > 1.5 ? uUnbuilt : ghostly * step(uProof, y);
  bool dim = ground.r + ground.g + ground.b < 0.3;
  if (uKey > 0.5) {
    color = vec4(ghostly > 1.5 && ghost > 0.5 ? bright : dark, 1.0);
    return;
  }
  vec3 n = normalize(vNormal);
  if (!gl_FrontFacing) {
    color = vec4(uIsBad > 0.5 ? bright : middle, 1.0);
    if (ghost > 0.5) color = vec4(ground, 1.0);
    return;
  }
  float facing = dot(n, uLight);
  if (ghost > 0.5) {
    float line = 1.0 - smoothstep(0.7, 1.7, abs(facing - 0.35) / fwidth(facing));
    color = vec4(mix(ground, ghostly > 1.5 ? bright : dark, line), 1.0);
    return;
  }
  float lit = uShade > 0.5 && facing > 0.0 ? sunlit(vChain, n) : 1.0;
  float shade = band(lit, 0.5);
  vec3 c = dark;
  if (dim) {
    float edge = dot(n, normalize(uLight * 0.9 - uEye * 0.75));
    c = mix(c, pale, band(facing, 0.5) * shade);
    c = mix(c, bright, band(edge, 0.5) * shade);
    color = vec4(c, 1.0);
    return;
  }
  float back = dot(n, normalize(uEye * 0.25 - uLight));
  c = mix(c, middle, band(back, 0.8));
  c = mix(c, middle, band(facing, 0.08) * shade);
  c = mix(c, pale, band(facing, 0.6) * shade);
  c = mix(c, bright, band(dot(n, normalize(uLight + uEye)), 0.965) * shade);
  color = vec4(c, 1.0);
}`;

const flatVertex = `#version 300 es
in vec2 corner;
uniform vec4 uBox;
uniform float uDepth;
out vec2 vCorner;
void main() {
  vCorner = corner;
  gl_Position = vec4(mix(uBox.xy, uBox.zw, corner), uDepth, 1.0);
}`;

const flatFragment = `#version 300 es
precision highp float;
in vec2 vCorner;
uniform sampler2D uMark;
uniform vec4 uColor;
uniform float uMarked;
out vec4 color;
void main() {
  float a = uMarked > 0.5 ? texture(uMark, vec2(vCorner.x, 1.0 - vCorner.y)).a : 1.0;
  if (a < 0.02) discard;
  color = vec4(uColor.rgb * a, a);
}`;

const buildLink = () => {
  const around = 44;
  const bends = 40;
  const path = [];
  for (let i = 0; i <= bends; i++) path.push([Math.PI * (i / bends), STRAIGHT]);
  for (let i = 0; i <= bends; i++) path.push([Math.PI * (1 + i / bends), -STRAIGHT]);
  const data = [];
  const faces = [];
  path.forEach(([angle, lift]) => {
    const out = [Math.cos(angle), Math.sin(angle)];
    for (let j = 0; j < around; j++) {
      const turn = (2 * Math.PI * j) / around;
      const n = [out[0] * Math.cos(turn), out[1] * Math.cos(turn), Math.sin(turn)];
      data.push(out[0] * BEND + n[0] * WIRE, out[1] * BEND + lift + n[1] * WIRE, n[2] * WIRE, ...n);
    }
  });
  path.forEach((_, i) => {
    const next = (i + 1) % path.length;
    for (let j = 0; j < around; j++) {
      const k = (j + 1) % around;
      const [a, b, c, d] = [i * around + j, next * around + j, next * around + k, i * around + k];
      faces.push(a, b, c, a, c, d);
    }
  });
  return { data: new Float32Array(data), faces: new Uint16Array(faces) };
};

const createForge = (surface) => {
  const gl = surface.getContext("webgl2", {
    antialias: true,
    alpha: false,
    powerPreference: "high-performance",
    failIfMajorPerformanceCaveat: true,
  });
  if (!gl) return null;
  const program = (vertex, fragment, attributes) => {
    const built = gl.createProgram();
    for (const [type, source] of [[gl.VERTEX_SHADER, vertex], [gl.FRAGMENT_SHADER, fragment]]) {
      const shader = gl.createShader(type);
      gl.shaderSource(shader, source);
      gl.compileShader(shader);
      if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) throw new Error(gl.getShaderInfoLog(shader));
      gl.attachShader(built, shader);
    }
    attributes.forEach((name, at) => gl.bindAttribLocation(built, at, name));
    gl.linkProgram(built);
    if (!gl.getProgramParameter(built, gl.LINK_STATUS)) throw new Error(gl.getProgramInfoLog(built));
    const at = {};
    const count = gl.getProgramParameter(built, gl.ACTIVE_UNIFORMS);
    for (let i = 0; i < count; i++) {
      const name = gl.getActiveUniform(built, i).name.replace("[0]", "");
      at[name] = gl.getUniformLocation(built, name);
    }
    return { built, at };
  };
  const steel = program(vertexSource, fragmentSource(false), ["position", "normal"]);
  const torn = program(vertexSource, fragmentSource(true), ["position", "normal"]);
  const flat = program(flatVertex, flatFragment, ["corner"]);
  const mesh = buildLink();
  const linkArray = gl.createVertexArray();
  gl.bindVertexArray(linkArray);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, mesh.data, gl.STATIC_DRAW);
  gl.enableVertexAttribArray(0);
  gl.enableVertexAttribArray(1);
  gl.vertexAttribPointer(0, 3, gl.FLOAT, false, 24, 0);
  gl.vertexAttribPointer(1, 3, gl.FLOAT, false, 24, 12);
  gl.bindBuffer(gl.ELEMENT_ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ELEMENT_ARRAY_BUFFER, mesh.faces, gl.STATIC_DRAW);
  const flatArray = gl.createVertexArray();
  gl.bindVertexArray(flatArray);
  gl.bindBuffer(gl.ARRAY_BUFFER, gl.createBuffer());
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([0, 0, 1, 0, 0, 1, 1, 1]), gl.STATIC_DRAW);
  gl.enableVertexAttribArray(0);
  gl.vertexAttribPointer(0, 2, gl.FLOAT, false, 8, 0);
  const mark = gl.createTexture();
  return { gl, steel, torn, flat, linkArray, flatArray, mark, faces: mesh.faces.length };
};

const paintMark = (forge, width) => {
  const { gl } = forge;
  const box = wordmark.viewBox.baseVal;
  const sheet = document.createElement("canvas");
  sheet.width = Math.max(1, Math.min(4096, Math.ceil(width)));
  sheet.height = Math.ceil((sheet.width * box.height) / box.width);
  const pen = sheet.getContext("2d");
  pen.scale(sheet.width / box.width, sheet.width / box.width);
  pen.translate(-box.x, -box.y);
  wordmark.querySelectorAll("path").forEach((path) => {
    pen.lineWidth = Number(path.getAttribute("stroke-width"));
    pen.stroke(new Path2D(path.getAttribute("d")));
  });
  gl.bindTexture(gl.TEXTURE_2D, forge.mark);
  gl.pixelStorei(gl.UNPACK_PREMULTIPLY_ALPHA_WEBGL, true);
  gl.texImage2D(gl.TEXTURE_2D, 0, gl.RGBA, gl.RGBA, gl.UNSIGNED_BYTE, sheet);
  gl.generateMipmap(gl.TEXTURE_2D);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_MIN_FILTER, gl.LINEAR_MIPMAP_LINEAR);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_S, gl.CLAMP_TO_EDGE);
  gl.texParameteri(gl.TEXTURE_2D, gl.TEXTURE_WRAP_T, gl.CLAMP_TO_EDGE);
};

const viewOf = (tilt, roll, twist) => {
  const [ct, st, cr, sr] = [Math.cos(tilt), Math.sin(tilt), Math.cos(roll), Math.sin(roll)];
  const across = [cr, sr, 0];
  const along = [-sr * ct, cr * ct, -st];
  const toward = [-sr * st, cr * st, ct];
  const [c, s] = [Math.cos(twist), Math.sin(twist)];
  return [...across.map((part, i) => part * c - toward[i] * s), ...along, ...toward.map((part, i) => part * c + across[i] * s)];
};

const unview = (m, v) => [
  m[0] * v[0] + m[1] * v[1] + m[2] * v[2],
  m[3] * v[0] + m[4] * v[1] + m[5] * v[2],
  m[6] * v[0] + m[7] * v[1] + m[8] * v[2],
];

const unit = (v) => {
  const size = Math.hypot(...v);
  return v.map((part) => part / size);
};

const light = unit([-0.55, 0.62, 0.62]);
const rest = [0, 0, 0, 1];

let forge = null;
let observer = null;
let layout = null;
let here = null;
let pending = 0;
let pulled = null;
let sharpness = 1;
let fence = null;
let fencedAt = 0;
let late = 0;
let lateFrames = 0;

const LATE_AFTER_MS = 70;
const LATE_FRAMES_MAX = 12;
const LATE_WEIGHT_MAX = 4;
const SHARPNESS_MIN = 0.4;

const noteSection = () => {
  here = scrollY > 0 ? sections.find((element) => element.getBoundingClientRect().bottom > innerHeight / 2) : null;
};

const stageLabel = (stage) => {
  const heading = stage.querySelector(".steps > .now h2") || stage.querySelector("h1, h2");
  return heading ? heading.textContent.trim().replace(/\s+/g, " ") : "";
};

const clearStage = (stage) => {
  stage.removeAttribute("tabindex");
  stage.removeAttribute("role");
  stage.removeAttribute("aria-label");
};

const syncStage = (stage, keep = document.activeElement === stage) => {
  if (!root.classList.contains("live")) {
    clearStage(stage);
    return;
  }
  const overflows = stage.scrollHeight > stage.clientHeight + 1 || stage.scrollWidth > stage.clientWidth + 1;
  if (overflows || keep) {
    stage.setAttribute("tabindex", "0");
    const label = stageLabel(stage);
    if (label) {
      stage.setAttribute("role", "region");
      stage.setAttribute("aria-label", label);
    } else {
      stage.removeAttribute("role");
      stage.removeAttribute("aria-label");
    }
  } else {
    clearStage(stage);
  }
};

const syncStages = () => stages.forEach((stage) => syncStage(stage));

const wear = (look) => {
  root.className = look;
  if (look === "still") {
    stages.forEach(clearStage);
    counters.forEach((number, i) => (number.textContent = countsWritten[i]));
  }
  here?.scrollIntoView({ block: "start", behavior: "instant" });
};

const goStill = () => {
  if (!forge) return;
  observer?.disconnect();
  observer = null;
  forge = null;
  fence = null;
  wear("still");
};

const watchPace = () => {
  const { gl } = forge;
  if (!fence) return;
  const done = gl.getSyncParameter(fence, gl.SYNC_STATUS) === gl.SIGNALED;
  if (!done) {
    late = Math.min(Math.floor((performance.now() - fencedAt) / LATE_AFTER_MS), LATE_WEIGHT_MAX);
    return;
  }
  gl.deleteSync(fence);
  fence = null;
  lateFrames = late ? lateFrames + late : Math.max(0, lateFrames - 1);
  late = 0;
  if (lateFrames < LATE_FRAMES_MAX) return;
  lateFrames = 0;
  if (sharpness <= SHARPNESS_MIN) {
    goStill();
    return;
  }
  measure(Math.max(SHARPNESS_MIN, sharpness * 0.75));
};

const markPace = () => {
  if (fence) return;
  const { gl } = forge;
  fence = gl.fenceSync(gl.SYNC_GPU_COMMANDS_COMPLETE, 0);
  gl.flush();
  fencedAt = performance.now();
};

const captionEnd = () => {
  const steps = document.querySelector("#limits .steps");
  return Math.max(...[...steps.querySelectorAll("dd")].map((line) => steps.offsetTop + line.offsetTop + line.offsetHeight));
};

const keylineWidth = (portrait) => (portrait ? KEYLINE_PORTRAIT : KEYLINE_WIDE);

const statusBand = () => {
  const stage = document.querySelector("#status .stage");
  const built = stage.querySelector(".built");
  const unbuilt = stage.querySelector(".unbuilt");
  return {
    top: built.offsetTop + built.offsetHeight,
    bottom: unbuilt.offsetTop,
    overflows: stage.scrollHeight > stage.clientHeight + 1,
  };
};

const blocksTextLeft = () => {
  const elements = [...document.querySelectorAll("#blocks .steps > *, #blocks .tally")];
  if (!elements.length) return null;
  const left = Math.min(...elements.map((element) => element.getBoundingClientRect().left));
  return Number.isFinite(left) ? left : null;
};

const blocksMaxRadius = (key, textLeft, width, canvasHeight, swell) => {
  const roll = key.roll * RADIANS;
  const tilt = key.tilt * RADIANS;
  const cosRoll = Math.cos(roll);
  const cosTilt = Math.cos(tilt);
  if (cosRoll <= 0 || cosTilt <= 0 || canvasHeight <= 0) return 0;
  const tanRoll = Math.tan(roll);
  const tanTilt = Math.tan(tilt);
  const availX = (textLeft - BLOCKS_GAP - ((key.x + 1) / 2) * width) / canvasHeight;
  let radiusMax = Infinity;
  for (const y of [-0.5 - key.y / 2, 0.5 - key.y / 2]) {
    const radialAvail = availX + y * tanRoll;
    const scaleW = 1 - (y * tanTilt) / (CAMERA * cosRoll);
    if (radialAvail <= 0 || scaleW <= 0) return 0;
    const denom = Math.hypot((CAMERA * scaleW) / cosRoll + radialAvail * tanRoll * tanTilt, radialAvail / cosTilt);
    const reach = (radialAvail * CAMERA) / denom;
    const swellView = swell / Math.min(scaleW, 1);
    const radius = reach > swellView ? (reach - swellView) / LINK_REACH : 0;
    radiusMax = Math.min(radiusMax, radius);
  }
  return radiusMax;
};

const measure = (nextSharpness = sharpness) => {
  const width = innerWidth;
  const height = innerHeight;
  const portrait = width < height * 0.86 || width < 760;
  const pixelRatio = Math.min(devicePixelRatio || 1, portrait ? 2.5 : 2);
  const clientHeight = canvas.clientHeight;
  const sizeAt = (scale) => {
    const density = Math.max(SHARPNESS_MIN, pixelRatio * scale);
    return {
      width: Math.max(1, Math.round(width * density)),
      height: Math.max(1, Math.round(clientHeight * density)),
      density,
    };
  };
  const next = sizeAt(nextSharpness);
  if (nextSharpness < sharpness) {
    const current = sizeAt(sharpness);
    if (next.width === current.width && next.height === current.height) return goStill();
    sharpness = nextSharpness;
  }
  const scroll = scrollY;
  const spans = sections.map((element) => {
    const box = element.getBoundingClientRect();
    const top = box.top + scroll;
    return { element, id: element.id, field: element.dataset.field, top, end: top + box.height, length: Math.max(box.height - height, 1) };
  });
  const keys = spans.flatMap(({ id, top, length }) =>
    (wide[id] || []).map((key) => ({ ...key, ...(portrait ? tall[id] : {}), ...(height < 720 ? (portrait ? lowTall : low)[id] : {}), scroll: top + key.at * length })),
  );
  const clearance = 1 - 2 * (captionEnd() / height + CHAIN_RISE + CAPTION_GAP);
  const canvasHeight = clientHeight || height;
  const band = statusBand();
  const swell = keylineWidth(portrait) / height;
  const availHalf = (band.bottom - band.top) / 2 - STATUS_GAP;
  const availFrac = availHalf > 0 ? availHalf / canvasHeight : 0;
  const maxReach = availFrac > 0 ? (availFrac * CAMERA) / Math.hypot(CAMERA, availFrac) : 0;
  const maxStatusR = maxReach > swell ? (maxReach - swell) / LINK_REACH : 0;
  const textLeft = portrait ? null : blocksTextLeft();
  for (const key of keys) {
    if (key.under) key.y = Math.max(Math.min(key.y, clearance), LOWEST);
    if (key.clearRight && textLeft !== null) {
      const maxBlockR = blocksMaxRadius(key, textLeft, width, canvasHeight, swell);
      key.r = Math.min(key.r, Math.max(BLOCKS_R_MIN, maxBlockR));
    }
    if (key.between) {
      if (!band.overflows && maxStatusR >= STATUS_R_MIN) {
        key.r = Math.min(key.r, maxStatusR);
        key.y = 1 - (band.top + band.bottom) / canvasHeight;
      } else {
        const reach = LINK_REACH * key.r + swell;
        const halfFrac = reach < CAMERA ? (reach * CAMERA) / Math.sqrt(CAMERA * CAMERA - reach * reach) : 1;
        key.y = 1 + 2 * halfFrac + STATUS_PARK_MARGIN;
      }
    }
  }
  const rider = keys.at(-1);
  if (rider.ride) rider.y += (2 * (rider.scroll - keys.at(-2).scroll)) / height;
  const marks = spans.flatMap(({ element, top, length }) =>
    (element.dataset.heights || "").split(" ").filter(Boolean).map((pair) => {
      const [at, value] = pair.split(":").map(Number);
      return { scroll: top + at * length, value };
    }),
  );
  layout = { width, height, portrait, spans, keys, marks };
  if (canvas.width !== next.width || canvas.height !== next.height) {
    canvas.width = next.width;
    canvas.height = next.height;
    paintMark(forge, wordmark.getBoundingClientRect().width * next.density);
  }
  syncStages();
};

const around = (list, scroll) => {
  let next = list.findIndex((key) => key.scroll > scroll);
  if (next === -1) next = list.length;
  const a = list[Math.max(0, next - 1)];
  const b = list[Math.min(list.length - 1, next)];
  return [a, b, a === b ? 0 : clamp((scroll - a.scroll) / Math.max(b.scroll - a.scroll, 1))];
};

const heightAt = (scroll) => {
  const [a, b, t] = around(layout.marks, scroll);
  return Math.round(mix(a.value, b.value, t));
};

const progressOf = (id, scroll) => {
  const span = layout.spans.find((each) => each.id === id);
  return clamp((scroll - span.top) / span.length);
};

const poseAt = (scroll) => {
  const [a, b, t] = around(layout.keys, scroll);
  const smooth = a.ride && b.ride ? t : ease(t);
  const pose = {};
  let hole = null;
  if (a.hole || b.hole) {
    const box = wordmarkHole.getBoundingClientRect();
    hole = {
      x: ((box.left + box.width / 2) / layout.width) * 2 - 1,
      y: 1 - ((box.top + box.height / 2) / layout.height) * 2,
    };
  }
  const from = a.hole ? { ...a, ...hole } : a;
  const to = b.hole ? { ...b, ...hole } : b;
  for (const name of ["x", "y", "r", "tilt", "roll"]) pose[name] = mix(from[name], to[name], smooth);
  pose.twist = mix(a.twist, b.twist, t);
  pose.pull = mix(a.pull, b.pull, a.at === 0.28 || b.at === 0.28 ? smooth : t);
  return pose;
};

const drawChain = (pose, state, dx) => {
  const { gl, steel, torn, linkArray, faces } = forge;
  const size = pose.r;
  const twist = pose.twist * RADIANS;
  const view = viewOf(pose.tilt * RADIANS, pose.roll * RADIANS, twist);
  const place = [(pose.x * layout.width) / layout.height / 2 + dx, pose.y / 2];
  const lightChain = unview(view, light);
  const eyeChain = unview(view, [0, 0, 1]);

  const shown = [];
  const reach = Math.ceil(2.4 / (size * PITCH)) + 2;
  const center = Math.round(pose.pull);
  const beyond = pose.tilt > 30 ? 34 : 0;
  for (let i = center - reach - beyond; i <= center + reach; i++) {
    let y = (pose.pull - i) * PITCH;
    let turn = (((i % 2) + 2) % 2) * Math.PI / 2;
    let late = 0;
    if (state.breaking && i > BAD) {
      y += PITCH * state.close;
      turn += (Math.PI / 2) * state.close;
    }
    if (i > state.last) continue;
    if (i > state.last - 1 && state.arrive < 1) late = (1 - state.arrive) * -PITCH * 2.2;
    y += late;
    const middle = [view[3] * y * size, view[4] * y * size, view[5] * y * size];
    const w = CAMERA - middle[2];
    const span = (STRAIGHT + BEND + WIRE) * size * 1.6;
    if (w < span + 0.12) continue;
    const sx = place[0] + (middle[0] * CAMERA) / w;
    const sy = place[1] + (middle[1] * CAMERA) / w;
    const far = (span * CAMERA) / (w - span * 0.5);
    if (Math.abs(sx) > layout.width / layout.height / 2 + far || Math.abs(sy) > 0.5 + far) continue;
    shown.push({ i, y, turn, w });
  }
  shown.sort((a, b) => a.w - b.w);
  const offset = (pose.pull - 2 * Math.round(pose.pull / 2)) * PITCH;
  const bounds = [-1e4, 1e4];
  if (state.last < 1e6) bounds[0] = (pose.pull - state.last) * PITCH - offset;

  let at = null;
  const use = (program) => {
    if (at === program.at) return;
    at = program.at;
    gl.useProgram(program.built);
    gl.uniformMatrix3fv(at.uView, false, view);
    gl.uniform4f(at.uPlace, place[0], place[1], size, CAMERA);
    gl.uniform2f(at.uScreen, canvas.width, canvas.height);
    gl.uniform3fv(at.uInk, state.inks);
    gl.uniform3fv(at.uBad, badPalette);
    gl.uniform2f(at.uEdges, state.edges[0], state.edges[1]);
    gl.uniform3fv(at.uGhost, state.ghosts);
    gl.uniform1f(at.uProof, state.proof);
    gl.uniform3fv(at.uLight, lightChain);
    gl.uniform3fv(at.uEye, eyeChain);
    gl.uniform2f(at.uRange, bounds[0], bounds[1]);
    gl.uniform1f(at.uOffset, offset);
  };

  const drawOne = (item, fly, move, cut, shade, pass) => {
    use(cut ? torn : steel);
    gl.uniform1f(at.uKey, pass === SHADE ? 0 : 1);
    if (cut && pass !== KEYLINE) gl.disable(gl.CULL_FACE);
    else gl.enable(gl.CULL_FACE);
    gl.uniform3f(at.uTurn, Math.cos(item.turn), Math.sin(item.turn), item.y);
    gl.uniform4fv(at.uFly, fly);
    gl.uniform3fv(at.uFlyMove, move);
    if (cut) gl.uniform1f(at.uCut, cut);
    gl.uniform1f(at.uShade, shade);
    gl.uniform1f(at.uIsBad, state.breaking && item.i === BAD ? 1 : 0);
    gl.uniform1f(at.uUnbuilt, item.i > UNBUILT ? 1 : 0);
    gl.uniform1f(at.uSwell, pass === KEYLINE ? ((state.line / layout.height) * (item.w / CAMERA)) / size : 0);
    gl.drawElements(gl.TRIANGLES, faces, gl.UNSIGNED_SHORT, 0);
  };

  gl.bindVertexArray(linkArray);
  for (const pass of [DEPTH, SHADE, KEYLINE]) {
    gl.colorMask(pass !== DEPTH, pass !== DEPTH, pass !== DEPTH, true);
    gl.cullFace(pass === KEYLINE ? gl.FRONT : gl.BACK);
    for (const item of shown) {
      if (state.breaking && item.i === BAD && state.fly > 0) {
        const t = state.fly;
        const drop = (side) => ({
          fly: quaternion([0.35, side * 0.4, side], t * (side > 0 ? 2.1 : 2.6)),
          move: [side * t * 9 + side * 0.25 * Math.min(1, t * 20), side * t * 3 - t * t * 17, 6 * t],
        });
        for (const side of [1, -1]) {
          const half = drop(side);
          drawOne(item, half.fly, half.move, side, 0, pass);
        }
      } else if (state.torn && item.i === TORN) {
        const t = state.shed;
        drawOne(item, quaternion([0.2, 0.3, 1], t * 1.2), [0, -t * t * 26, 0], 1, t > 0 ? 0 : 1, pass);
      } else {
        drawOne(item, rest, [0, 0, 0], 0, state.breaking && state.fly > 0 ? (Math.abs(item.i - BAD) < 3 ? 0 : 1) : 1, pass);
      }
    }
  }
};

const quaternion = (axis, angle) => {
  const [x, y, z] = unit(axis);
  const s = Math.sin(angle / 2);
  return [x * s, y * s, z * s, Math.cos(angle / 2)];
};

const drawField = (color, top, bottom) => {
  const { gl, flat, flatArray } = forge;
  gl.useProgram(flat.built);
  gl.bindVertexArray(flatArray);
  gl.uniform4f(flat.at.uBox, -1, bottom, 1, top);
  gl.uniform1f(flat.at.uDepth, 0.9999);
  gl.uniform1f(flat.at.uMarked, 0);
  gl.uniform4f(flat.at.uColor, color[0], color[1], color[2], 1);
  gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
};

const drawMark = () => {
  const box = wordmark.getBoundingClientRect();
  if (box.bottom < 0) return;
  const { gl, flat, flatArray } = forge;
  gl.useProgram(flat.built);
  gl.bindVertexArray(flatArray);
  const x = (value) => (value / layout.width) * 2 - 1;
  const y = (value) => 1 - (value / canvas.clientHeight) * 2;
  gl.uniform4f(flat.at.uBox, x(box.left), y(box.bottom), x(box.right), y(box.top));
  gl.uniform1f(flat.at.uDepth, 1 - 0.2 / CAMERA);
  gl.uniform1f(flat.at.uMarked, 1);
  const ink = rgb(inks.orange[1]);
  gl.uniform4f(flat.at.uColor, ink[0], ink[1], ink[2], 1);
  gl.bindTexture(gl.TEXTURE_2D, forge.mark);
  gl.disable(gl.CULL_FACE);
  gl.enable(gl.BLEND);
  gl.blendFunc(gl.ONE, gl.ONE_MINUS_SRC_ALPHA);
  gl.drawArrays(gl.TRIANGLE_STRIP, 0, 4);
  gl.disable(gl.BLEND);
};

const rewindStage = (steps, step) => {
  const stage = steps.parentElement;
  const focused = step.querySelector(":focus");
  stage.scrollTop = focused ? steps.offsetTop + focused.offsetTop + focused.offsetHeight + FOCUS_GAP - stage.clientHeight : 0;
};

const setSteps = (scroll) => {
  for (const { element, top, end, length } of layout.spans) {
    const entering = (top - scroll) / layout.height;
    const leaving = 1 - (end - scroll) / layout.height;
    const keep = element.dataset.keep;
    element.classList.toggle("off", (keep !== "in" && entering > Number(element.dataset.enter ?? 0.26)) || (keep !== "out" && leaving > 0.2));
    const p = (scroll - top) / length;
    for (const group of element.querySelectorAll(".steps, .mark")) {
      const steps = [...group.children];
      const current = Math.max(steps.findLastIndex((step) => p >= Number(step.dataset.step)), 0);
      const changed = !steps[current].classList.contains("now");
      steps.forEach((step, i) => {
        step.classList.toggle("now", i === current);
        step.classList.toggle("past", i < current);
      });
      if (changed) {
        if (group.classList.contains("steps")) rewindStage(group, steps[current]);
        const stage = group.closest(".stage");
        if (stage) syncStage(stage);
      }
    }
  }
};

const draw = () => {
  pending = 0;
  if (!forge) return;
  noteSection();
  if (!root.classList.contains("live")) return;
  watchPace();
  if (!forge) return;
  const scroll = clamp(scrollY, 0, root.scrollHeight - innerHeight);
  const { gl } = forge;
  const height = layout.height;
  const ratio = canvas.height / canvas.clientHeight;
  const plug = progressOf("plug", scroll);
  const dark = plug > 0.4 && plug < 0.7;
  root.classList.toggle("dark", dark);

  const visible = layout.spans.filter(({ top, end }) => end > scroll && top < scroll + height).slice(0, 3);
  while (visible.length < 3) visible.push(visible[visible.length - 1]);
  const fields = visible.map(({ id, field }) => (id === "plug" && dark ? "black" : field));
  const edge = (span) => canvas.height - (span.end - scroll) * ratio;
  const inkList = new Float32Array(45);
  fields.forEach((name, i) => inkList.set(palettes[name], i * 15));
  const headers = progressOf("headers", scroll);
  const broken = progressOf("broken", scroll);

  const pose = poseAt(scroll);
  const settled = pulled === null || Math.abs(pose.pull - pulled) > 12;
  pulled = settled ? pose.pull : mix(pulled, pose.pull, 0.32);
  const moving = Math.abs(pose.pull - pulled) > 0.002;
  if (!moving) pulled = pose.pull;
  pose.pull = pulled;

  const growing = plug > 0 && plug < 1;
  let last = progressOf("status", scroll) > 0.5 ? TIP : 1e9;
  let arrive = 1;
  if (growing) {
    const written = plug < 0.4 ? 136.5 + (plug / 0.4) * 4.5 : plug < 0.78 ? TORN : TORN + ((plug - 0.78) / 0.22) * 14;
    last = plug < 0.4 ? Math.min(TORN - 1, Math.floor(written)) : Math.floor(written);
    arrive = plug < 0.4 && written < TORN ? ramp(written % 1, 0, 0.6) : plug < 0.78 ? 1 : ramp(written % 1, 0, 0.6);
    if (plug >= 0.74 && plug < 0.78) last = TORN - 1;
  }
  const state = {
    inks: inkList,
    edges: [edge(visible[0]), edge(visible[1])],
    ghosts: visible.map(({ id }) => (id === "headers" ? 1 : id === "status" ? 2 : 0)),
    proof: mix(-0.02, 1.02, ramp(headers, 0.52, 0.86)) * canvas.height,
    line: keylineWidth(layout.portrait),
    breaking: broken > 0 && scroll < layout.spans.find(({ id }) => id === "plug").top,
    fly: broken < 0.3 ? 0 : (broken - 0.3) / 0.45,
    close: ramp(broken, 0.5, 0.64),
    torn: plug >= 0.4 && plug < 0.74,
    shed: clamp((plug - 0.68) / 0.06),
    last,
    arrive,
  };

  gl.viewport(0, 0, canvas.width, canvas.height);
  gl.disable(gl.DEPTH_TEST);
  gl.disable(gl.CULL_FACE);
  gl.depthMask(false);
  const ndc = (value) => clamp((value / canvas.height) * 2 - 1, -1, 1);
  drawField(palettes[fields[2]], 1, -1);
  drawField(palettes[fields[1]], 1, ndc(state.edges[1]));
  drawField(palettes[fields[0]], 1, ndc(state.edges[0]));
  gl.enable(gl.DEPTH_TEST);
  gl.depthFunc(gl.LEQUAL);
  gl.depthMask(true);
  gl.clear(gl.DEPTH_BUFFER_BIT);

  const statusTop = layout.spans.find(({ id }) => id === "status").top;
  const twin = progressOf("code", scroll);
  const apart = ramp(twin, 0.42, 0.6) * (1 - ramp(scroll, statusTop - height * 0.75, statusTop - height * 0.26));
  if (apart > 0) {
    const gap = apart * (layout.portrait ? 0 : 0.19);
    const lift = apart * (layout.portrait ? 0.17 : 0);
    drawChain({ ...pose, y: pose.y + lift }, state, -gap);
    drawChain({ ...pose, y: pose.y - lift }, state, gap);
  } else {
    drawChain(pose, state, 0);
  }
  drawMark();
  markPace();

  const under = visible[0].end - scroll > 40 ? fields[0] : fields[1];
  topBar.dataset.over = under;
  topBar.classList.toggle("gone", layout.spans.at(-1).top < scroll - 60);
  const count = grouped.format(heightAt(scroll));
  let shownLarge = false;
  counters.forEach((number) => {
    if (number.textContent !== count) number.textContent = count;
  });
  for (const { element, top, end } of layout.spans) {
    if (element.querySelector(".stage .count") && top < scroll + height * 0.6 && end > scroll + height * 0.4) shownLarge = true;
  }
  smallHeight.classList.toggle("away", shownLarge);
  setSteps(scroll);
  if (moving) request();
};

const request = () => {
  if (!pending) pending = requestAnimationFrame(draw);
};

const fits = () => innerHeight >= 520;

const remeasure = () => {
  if (!forge) return;
  const look = fits() ? "live" : "still";
  if (!root.classList.contains(look)) wear(look);
  if (look === "still") return;
  measure();
  request();
};

const begin = () => {
  if (!stillness.matches) {
    try {
      forge = createForge(canvas);
    } catch {
      forge = null;
    }
  }
  if (!forge) {
    root.className = "still";
    return;
  }
  addEventListener("error", goStill);
  remeasure();
  addEventListener("scroll", request, { passive: true, capture: true });
  addEventListener("resize", remeasure);
  document.fonts.ready.then(remeasure);
  if (typeof ResizeObserver === "function") {
    observer = new ResizeObserver(remeasure);
    document.querySelectorAll(".stage, #status .built, #status .unbuilt, #limits .steps, #blocks .tally").forEach((element) => observer.observe(element));
  }
  canvas.addEventListener("webglcontextlost", goStill);
};

stillness.addEventListener("change", () => location.reload());

document.addEventListener("focusin", ({ target }) => {
  if (!layout) return;
  const step = target.closest?.(".live .steps > *");
  if (step) {
    const section = step.closest("section");
    if (!section || (step.classList.contains("now") && !section.classList.contains("off"))) return;
    requestAnimationFrame(() => {
      if (!root.classList.contains("live") || !layout || !step.contains(document.activeElement)) return;
      const current = layout.spans.find(({ element }) => element === section);
      if (!current) return;
      const from = Number(step.dataset.step);
      const to = Number(step.nextElementSibling?.dataset.step ?? 1);
      scrollTo({ top: current.top + (from + (to - from) * 0.4) * current.length, behavior: "instant" });
      request();
    });
    return;
  }
  const stage = target.matches?.(".live .stage") ? target : null;
  if (!stage) return;
  const section = stage.closest("section");
  const span = layout.spans.find(({ element }) => element === section);
  if (!span) return;
  if (!section.classList.contains("off") && scrollY >= span.top - 1 && scrollY <= span.top + span.length + 1) return;
  requestAnimationFrame(() => {
    if (!root.classList.contains("live") || !layout || document.activeElement !== stage) return;
    const current = layout.spans.find(({ element }) => element === section);
    if (!current) return;
    scrollTo({ top: current.top, behavior: "instant" });
    request();
  });
});

document.addEventListener("focusout", ({ target, relatedTarget }) => {
  if (target.matches?.(".live .stage") && target !== relatedTarget) syncStage(target, false);
});

const said = document.querySelector(".said");
document.querySelectorAll("[data-copy]").forEach((button) => {
  const code = document.getElementById(button.dataset.copy);
  const label = button.textContent;
  const name = button.getAttribute("aria-label");
  const show = (text) => {
    button.textContent = text;
    button.setAttribute("aria-label", name.replace(label, text));
  };
  let reset = 0;
  button.hidden = false;
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(code.textContent.trim());
      show("Copied");
      said.textContent = "Command copied";
    } catch {
      getSelection().selectAllChildren(code);
      show("Selected");
      said.textContent = "Command selected. Press Control C or Command C to copy it.";
    }
    clearTimeout(reset);
    reset = setTimeout(() => {
      show(label);
      said.textContent = "";
    }, 2200);
  });
});

begin();
