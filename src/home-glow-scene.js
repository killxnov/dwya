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


export function createGlowRenderer(element, onReady) {
  const gl = element.getContext('webgl', {
    alpha:false,antialias:false,depth:false,stencil:false,powerPreference:'low-power',
  });
  if (!gl) return null;
  let scene = createScene(gl);
  if (!scene) return null;
  let frame=null,elapsed=0,last=0,painted=0,state=null,displayed=false;
  const schedule = callback => typeof requestAnimationFrame === 'function'
    ? requestAnimationFrame(callback):setTimeout(()=>callback(performance.now()),34);
  const cancel = token => {
    if(token===null)return;
    if(typeof cancelAnimationFrame==='function')cancelAnimationFrame(token);else clearTimeout(token);
  };
  function ready(value){if(displayed!==value){displayed=value;onReady(value);}}
  function draw(){
    if(!scene||!state?.visible)return;
    scene.draw(element.width,element.height,state.reduced?0:elapsed);
    ready(true);
  }
  function tick(now){
    elapsed+=Math.min(now-last,80);last=now;
    if(now-painted>=32){draw();painted=now;}
    frame=schedule(tick);
  }
  function update(next){
    state=next;cancel(frame);frame=null;
    if(!scene||!state.visible)return;
    if(element.width!==state.width)element.width=state.width;
    if(element.height!==state.height)element.height=state.height;
    draw();
    if(!state.reduced){last=performance.now();painted=last;frame=schedule(tick);}
  }
  function lost(event){event.preventDefault();cancel(frame);frame=null;scene=null;ready(false);}
  function restore(){scene=createScene(gl);if(scene&&state)update(state);}
  element.addEventListener('webglcontextlost',lost);
  element.addEventListener('webglcontextrestored',restore);
  return {
    update,
    dispose(){
      cancel(frame);frame=null;
      element.removeEventListener('webglcontextlost',lost);
      element.removeEventListener('webglcontextrestored',restore);
      scene?.dispose();scene=null;ready(false);
    },
  };
}
