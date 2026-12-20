import { useEffect, useRef } from 'react';
export default function useFocusTrap(open,restoreSelector,initialSelector) {
  const ref=useRef(null);
  useEffect(()=>{
    if(!open||!ref.current)return;
    const root=ref.current,previous=document.activeElement;
    const focusable=()=>[...root.querySelectorAll('button:not(:disabled),a[href],input:not(:disabled),textarea:not(:disabled),select:not(:disabled),summary,[tabindex="0"]')].filter(el=>el.getClientRects().length&&!el.closest('[inert]'));
    ((initialSelector && root.querySelector(initialSelector)) || focusable()[0])?.focus();
    const handle=e=>{if(e.key!=='Tab')return;const items=focusable(),first=items[0],last=items.at(-1);if(!first){e.preventDefault();return;}if(e.shiftKey&&(document.activeElement===first||!root.contains(document.activeElement))){e.preventDefault();last.focus();}else if(!e.shiftKey&&(document.activeElement===last||!root.contains(document.activeElement))){e.preventDefault();first.focus();}};
    root.addEventListener('keydown',handle);
    return()=>{root.removeEventListener('keydown',handle);requestAnimationFrame(()=>{const target=restoreSelector?[...document.querySelectorAll(restoreSelector)].find(el=>el.getClientRects().length&&!el.closest('[inert]')):previous;target?.focus();});};
  },[open,restoreSelector,initialSelector]);
  return ref;
}
