import { useEffect, useRef } from 'react';
import './home-glow.css';

const vertex = `
attribute vec2 position;
void main() { gl_Position = vec4(position, 0.0, 1.0); }
`;

const fragment = `
precision mediump float;
uniform vec2 resolution;
uniform float phase;

float cloud(vec2 p, vec2 center, vec2 size) {
  vec2 d = (p - center) / size;
  return exp(-dot(d, d));
}

void main() {
  vec2 uv = gl_FragCoord.xy / resolution;
  float s = sin(phase), c = cos(phase);
  vec2 p = uv;
  p.x += 0.065 * sin(uv.y * 5.5 + phase) + 0.03 * s;
  p.y += 0.065 * sin(uv.x * 6.0 - phase) + 0.03 * c;

  vec3 night = vec3(0.0353);
  vec3 shadow = vec3(0.29);
  vec3 pearl = vec3(0.83);
  vec3 silver = vec3(0.54);

  float edge = 0.49 + 0.11 * sin(p.x * 5.7 + 0.6) + 0.08 * sin(p.x * 12.0 - 1.0);
  float body = 1.0 - smoothstep(edge - 0.20, edge + 0.13, p.y);
  float mantle = cloud(p, vec2(0.29, 0.22), vec2(0.38, 0.31));
  float ripple = p.y - 0.17 - 0.11 * sin(p.x * 8.0 - 0.4);
  float crest = exp(-42.0 * ripple * ripple);
  float light = clamp(0.27 + 0.28 * crest + 0.45 * cloud(p, vec2(0.61, 0.16), vec2(0.30, 0.38)), 0.0, 1.0);
  vec3 tint = mix(shadow, pearl, light);
  float plum = cloud(p, vec2(0.91, 0.16), vec2(0.14, 0.45));
  tint = mix(tint, silver, smoothstep(0.11, 0.80, plum) * 0.94);

  // A soft diagonal crease carves depth into the warm field.
  vec2 q = p - vec2(0.64 + 0.04 * s, 0.43 + 0.02 * c);
  q = mat2(0.82, -0.57, 0.57, 0.82) * q;
  float fold = cloud(q, vec2(0.0), vec2(0.30, 0.107));
  float sheen = cloud(q, vec2(-0.01, -0.13), vec2(0.25, 0.075));
  float warm = clamp(body * (0.78 + 0.22 * mantle) + 0.28 * plum, 0.0, 1.0);
  warm *= 1.0 - 0.88 * fold;
  tint += vec3(0.13) * sheen;

  // Keep the wordmark and navigation legible while color glows below.
  float fade = 1.0 - smoothstep(0.41, 0.81, uv.y);
  vec3 color = mix(night, tint, warm * fade);
  gl_FragColor = vec4(color, 1.0);
}
`;

function createScene(gl) {
  const program = gl.createProgram();
  const buffer = gl.createBuffer();
  if (!program || !buffer) return null;
  const dispose = () => {
    gl.deleteBuffer(buffer);
    gl.deleteProgram(program);
  };

  for (const [type, source] of [[gl.VERTEX_SHADER, vertex], [gl.FRAGMENT_SHADER, fragment]]) {
    const shader = gl.createShader(type);
    if (!shader) { dispose(); return null; }
    gl.shaderSource(shader, source);
    gl.compileShader(shader);
    if (!gl.getShaderParameter(shader, gl.COMPILE_STATUS)) {
      gl.deleteShader(shader);
      dispose();
      return null;
    }
    gl.attachShader(program, shader);
    gl.deleteShader(shader);
  }
  gl.linkProgram(program);
  if (!gl.getProgramParameter(program, gl.LINK_STATUS)) { dispose(); return null; }
  gl.useProgram(program);
  gl.bindBuffer(gl.ARRAY_BUFFER, buffer);
  gl.bufferData(gl.ARRAY_BUFFER, new Float32Array([-1, -1, 3, -1, -1, 3]), gl.STATIC_DRAW);
  const position = gl.getAttribLocation(program, 'position');
  gl.enableVertexAttribArray(position);
  gl.vertexAttribPointer(position, 2, gl.FLOAT, false, 0, 0);
  const resolution = gl.getUniformLocation(program, 'resolution');
  const phase = gl.getUniformLocation(program, 'phase');

  return {
    dispose,
    draw(width, height, time) {
      gl.viewport(0, 0, width, height);
      gl.uniform2f(resolution, width, height);
      gl.uniform1f(phase, (time % 22000) * (2 * Math.PI / 22000));
      gl.drawArrays(gl.TRIANGLES, 0, 3);
    }
  };
}

export default function HomeGlow() {
  const canvas = useRef(null);
  useEffect(() => {
    const element = canvas.current;
    const gl = element.getContext('webgl', {
      alpha: false, antialias: false, depth: false, stencil: false, powerPreference: 'low-power',
    });
    if (!gl) return;
    const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
    let scene = null;
    let frame = 0;
    let elapsed = 0;
    let last = 0;
    let painted = 0;

    function resize() {
      const width = element.clientWidth;
      const height = element.clientHeight;
      if (!width || !height) return;
      const scale = Math.min(0.78, Math.sqrt(720000 / (width * height)));
      const w = Math.max(1, Math.round(width * scale));
      const h = Math.max(1, Math.round(height * scale));
      if (element.width !== w) element.width = w;
      if (element.height !== h) element.height = h;
      draw();
    }
    function draw() {
      scene?.draw(element.width, element.height, motion.matches ? 0 : elapsed);
    }
    function tick(now) {
      elapsed += Math.min(now - last, 80);
      last = now;
      if (now - painted >= 32) { draw(); painted = now; }
      frame = requestAnimationFrame(tick);
    }
    function sync() {
      cancelAnimationFrame(frame);
      if (!scene) return;
      draw();
      if (!motion.matches && !document.hidden) {
        last = performance.now();
        painted = last;
        frame = requestAnimationFrame(tick);
      }
    }
    function lost(event) {
      event.preventDefault();
      scene = null;
      cancelAnimationFrame(frame);
      delete element.dataset.ready;
    }
    function start() {
      scene = createScene(gl);
      if (!scene) return;
      resize();
      element.dataset.ready = 'true';
      sync();
    }

    element.addEventListener('webglcontextlost', lost);
    element.addEventListener('webglcontextrestored', start);
    const observer = new ResizeObserver(resize);
    observer.observe(element);
    motion.addEventListener('change', sync);
    document.addEventListener('visibilitychange', sync);
    start();
    return () => {
      cancelAnimationFrame(frame);
      observer.disconnect();
      motion.removeEventListener('change', sync);
      document.removeEventListener('visibilitychange', sync);
      element.removeEventListener('webglcontextlost', lost);
      element.removeEventListener('webglcontextrestored', start);
      delete element.dataset.ready;
      scene?.dispose();
    };
  }, []);
  return <div className="home-glow" aria-hidden="true"><canvas ref={canvas} /></div>;
}
