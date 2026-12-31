import { createGlowRenderer } from './home-glow-scene.js';
let renderer = null;
self.addEventListener('message', ({data}) => {
  if(data?.type === 'initialize'){
    try{
      renderer=createGlowRenderer(data.canvas,ready=>self.postMessage({type:'ready',ready}));
      if(!renderer)self.postMessage({type:'failed'});
    }catch{self.postMessage({type:'failed'});}
  }else if(data?.type==='update'){
    try{renderer?.update(data.state);}catch{self.postMessage({type:'failed'});}
  }
});