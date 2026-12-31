import { useEffect, useRef } from 'react';
import {useMotionPreference} from './motion-preference.js';
import { createGlowRenderer } from './home-glow-scene.js';
import './home-glow.css';

export default function HomeGlow() {
  const hostRef = useRef(null);
  const {reduced}=useMotionPreference();
  useEffect(() => {
    if(reduced)return;
    const host = hostRef.current;
    const canvas = document.createElement('canvas');
    host.appendChild(canvas);
    const motion = window.matchMedia('(prefers-reduced-motion: reduce)');
    let intersecting = true, worker = null, renderer = null, disposed = false;
    let previous = '';
    const markReady = ready => {
      if (disposed) return;
      if (ready) canvas.dataset.ready = 'true';
      else delete canvas.dataset.ready;
    };
    const sync = () => {
      const width = host.clientWidth, height = host.clientHeight;
      if (!width || !height) return;
      const scale = Math.min(.78, Math.sqrt((worker ? 720000 : 360000) / (width * height)));
      const state = {
        width: Math.max(1, Math.round(width * scale)),
        height: Math.max(1, Math.round(height * scale)),
        visible: intersecting && !document.hidden,
        reduced: motion.matches,
      };
      const signature = JSON.stringify(state);
      if (signature === previous) return;
      previous = signature;
      if (worker) worker.postMessage({type:'update',state});
      else renderer?.update(state);
    };
    const failWorker = () => {
      if (disposed) return;
      worker?.terminate();
      worker = null;
      markReady(false);
      // A transferred canvas cannot be reused; the CSS glow stays visible.
    };
    try {
      if (typeof Worker === 'function' && typeof canvas.transferControlToOffscreen === 'function') {
        worker = new Worker(new URL('./home-glow.worker.js', import.meta.url), {type:'module'});
        const offscreen = canvas.transferControlToOffscreen();
        worker.onmessage = ({data}) => {
          if (data?.type === 'ready') markReady(data.ready === true);
          if (data?.type === 'failed') failWorker();
        };
        worker.onerror = failWorker;
        worker.postMessage({type:'initialize',canvas:offscreen}, [offscreen]);
      } else {
        renderer = createGlowRenderer(canvas, markReady);
      }
    } catch { failWorker(); }
    const resize = new ResizeObserver(sync);
    resize.observe(host);
    const intersection = typeof IntersectionObserver === 'function'
      ? new IntersectionObserver(([entry]) => { intersecting = entry.isIntersecting; sync(); })
      : null;
    intersection?.observe(host);
    motion.addEventListener('change', sync);
    document.addEventListener('visibilitychange', sync);
    sync();
    return () => {
      disposed = true;
      resize.disconnect();
      intersection?.disconnect();
      motion.removeEventListener('change', sync);
      document.removeEventListener('visibilitychange', sync);
      worker?.terminate();
      renderer?.dispose();
      canvas.remove();
    };
  }, [reduced]);
  return <div className="home-glow" aria-hidden="true" ref={hostRef}/>;
}