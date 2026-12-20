import { useEffect, useRef, useState } from 'react';
import { CircleAlert, Loader2, Save } from 'lucide-react';
import './editor-actions.css';

export default function EditorActions({ visible, saving, error, onSave }) {
 const [keyboardOpen,setKeyboardOpen]=useState(false);
 const barRef=useRef(null);
 useEffect(()=>{
  const bar=barRef.current;
  const editor=bar?.closest('.profile-editor');
  if(!editor)return;
  const measure=()=>{if(bar.offsetHeight)editor.style.setProperty('--editor-actions-height',bar.offsetHeight+'px');};
  const observer=new ResizeObserver(measure);
  measure();
  observer.observe(bar);
  return ()=>{observer.disconnect();editor.style.removeProperty('--editor-actions-height');};
 },[]);
 useEffect(()=>{
  const viewport=window.visualViewport;
  if(!viewport)return;
  const sync=()=>{
   const focused=document.activeElement?.matches('textarea,input:not([type]),input:is([type="text"],[type="url"],[type="email"],[type="search"],[type="password"])');
   setKeyboardOpen(Boolean(focused&&viewport.scale===1&&window.innerHeight-viewport.height>125));
  };
  const focus=()=>queueMicrotask(sync);
  viewport.addEventListener('resize',sync);
  document.addEventListener('focusin',focus);
  document.addEventListener('focusout',focus);
  sync();
  return ()=>{
   viewport.removeEventListener('resize',sync);
   document.removeEventListener('focusin',focus);
   document.removeEventListener('focusout',focus);
  };
 },[]);
 const message=saving?'Salvando…':'Alterações não salvas';
 return <div className="editor-actions-viewport" data-visible={visible||undefined} data-keyboard-open={keyboardOpen||undefined} inert={!visible||keyboardOpen}>
  <section ref={barRef} className="editor-actions-bar" aria-label="Ações do perfil">
   {error&&<p className="editor-actions-error" role="alert"><CircleAlert size={16} aria-hidden="true"/>{error}</p>}
   {!saving&&<span className="sr-only" id="editor-save-warning">Ao salvar, as alterações ficam visíveis no seu perfil público.</span>}
   <div className="editor-actions-row">
    <span className="editor-actions-status" role="status" aria-atomic="true">{visible?message:''}</span>
    <div className="editor-actions-buttons" aria-busy={saving}>
     <button type="button" className="primary-button editor-action" data-publish-trigger onClick={onSave} disabled={saving} aria-describedby={saving?undefined:'editor-save-warning'}>
      {saving?<Loader2 size={16} className="spin" aria-hidden="true"/>:<Save size={16} aria-hidden="true"/>}{saving?'Salvando…':'Salvar'}
     </button>
    </div>
   </div>
  </section>
 </div>;
}
