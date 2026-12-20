import { useEffect, useId, useRef, useState } from 'react';
import { ArrowDown, ArrowUp, ChevronDown, Eye, EyeOff, Plus, Trash2 } from 'lucide-react';
import { iconLabels, iconMap, SocialIcon } from './icons';
import './editor-links.css';

const names = {
  instagram:'Instagram', github:'GitHub', linkedin:'LinkedIn', youtube:'YouTube', twitter:'X / Twitter',
  mail:'E-mail', globe:'Site', music:'Música',
  link:'Link', twitch:'Twitch', ...iconLabels
};

function linkAddress(value) {
  try {
    const url = new URL(value);
    if (['https:','http:'].includes(url.protocol)) return url.hostname.replace(/^www\./i,'');
    if (url.protocol === 'mailto:') return url.pathname;
  } catch { /* Address may be incomplete while editing. */ }
  return '';
}

function LinkRow({ link, index, total, expanded, focusAddress, autoTitle, onToggle, onRemove, updateLink, moveLink, UploadField, onUploadError, registerTrigger }) {
  const id = useId();
  const addressField = useRef(null);
  const [addressTouched, setAddressTouched] = useState(false);
  const [pickIcon, setPickIcon] = useState(false);
  const iconTrigger = useRef(null);
  const address = linkAddress(link.url);
  const title = address || (link.url && link.url !== 'https://' ? link.url : 'Endereço não definido');
  const invalidAddress = addressTouched && !address;
  const selectedIcon = Object.hasOwn(iconMap,link.icon) ? link.icon : 'link';
  const set = (key, value) => updateLink(link.id, key, value);
  useEffect(() => {
    if (expanded && focusAddress) addressField.current?.focus();
  }, [expanded, focusAddress]);

  function changeAddress(value) {
    set('url', value);
    const derivedTitle = linkAddress(value);
    if (autoTitle && derivedTitle) set('title', derivedTitle.slice(0,60));
  }

  function toggle() {
    if (expanded) setPickIcon(false);
    onToggle();
  }

  function chooseIcon(icon) {
    set('icon', icon);
    if (link.customIcon) set('customIcon', '');
    setPickIcon(false);
    iconTrigger.current?.focus();
  }

  return (
    <li className="editor-link-row" data-open={expanded} data-visible={link.visible}>
      <div className="editor-link-summary">
        <button ref={registerTrigger} type="button" className="editor-link-expand"
          onClick={toggle} aria-expanded={expanded} aria-controls={id + '-fields'}>
          <span className="editor-link-icon"><SocialIcon name={link.icon} custom={link.customIcon} size={19}/></span>
          <span className="editor-link-label"><strong>{title}</strong></span>
          <ChevronDown className="editor-link-chevron" size={16} aria-hidden="true"/>
        </button>
        <div className="editor-link-actions" role="group" aria-label={'Ações de ' + title}>
          <button type="button" disabled={index === 0} onClick={() => moveLink(index,-1)} aria-label={'Mover ' + title + ' para cima'}><ArrowUp size={16} aria-hidden="true"/></button>
          <button type="button" disabled={index === total-1} onClick={() => moveLink(index,1)} aria-label={'Mover ' + title + ' para baixo'}><ArrowDown size={16} aria-hidden="true"/></button>
          <button type="button" onClick={() => set('visible',!link.visible)} aria-label={(link.visible ? 'Ocultar ' : 'Mostrar ') + title}>{link.visible ? <Eye size={17} aria-hidden="true"/> : <EyeOff size={17} aria-hidden="true"/>}</button>
          <button type="button" className="icon-button destructive destructive--icon" onClick={onRemove} aria-label={'Remover link: ' + title}><Trash2 size={16} aria-hidden="true"/></button>
        </div>
      </div>
      <div id={id + '-fields'} className="editor-link-fields" hidden={!expanded}>
        {expanded && <>
          <label className="field">
            <span>Endereço</span>
            <input ref={addressField} type="url" inputMode="url" value={link.url} placeholder="https://" maxLength={2048}
              onChange={e => changeAddress(e.target.value)} onBlur={() => setAddressTouched(true)}
              aria-invalid={invalidAddress || undefined} aria-describedby={invalidAddress ? id + '-address-error' : undefined}/>
            {invalidAddress && <small id={id + '-address-error'}>Use um endereço válido com http://, https:// ou mailto:.</small>}
          </label>
          <div className="editor-link-icon-field" onKeyDown={event => {
            if (event.key !== 'Escape' || !pickIcon) return;
            setPickIcon(false);
            iconTrigger.current?.focus();
          }}>
            <span id={id + '-icon-label'}>Ícone</span>
            <button ref={iconTrigger} type="button" className="secondary-button editor-link-icon-trigger"
              aria-expanded={pickIcon} aria-controls={id + '-icons'} onClick={() => setPickIcon(value => !value)}>
              <SocialIcon name={link.icon} custom={link.customIcon} size={18}/>
              {link.customIcon ? 'Ícone personalizado' : names[selectedIcon] || names.link}
              <ChevronDown size={15} aria-hidden="true"/>
            </button>
            <div id={id + '-icons'} hidden={!pickIcon} className="editor-link-icon-options" role="group" aria-labelledby={id + '-icon-label'}>
              {Object.keys(iconMap).map(icon => (
                <button key={icon} type="button" aria-label={names[icon]} title={names[icon]}
                  aria-pressed={!link.customIcon && selectedIcon === icon} onClick={() => chooseIcon(icon)}>
                  <SocialIcon name={icon} size={20}/>
                </button>
              ))}
            </div>
          </div>
          <details className="editor-link-custom">
            <summary>Ícone personalizado</summary>
            <UploadField label="Imagem do ícone" kind="icon" value={link.customIcon}
              onChange={value => set('customIcon',value)} onError={onUploadError}/>
          </details>
          <label className="toggle-field">
            <span>Exibir como cartão em destaque</span>
            <input type="checkbox" checked={link.featured} onChange={e => set('featured',e.target.checked)}/>
            <span className="toggle" aria-hidden="true"/>
          </label>
        </>}
      </div>
    </li>
  );
}

export default function EditorLinks({ links, updateLinks, updateLink, moveLink, UploadField, onUploadError }) {
  const [openId,setOpenId] = useState(null);
  const [newId,setNewId] = useState(null);
  const newLinks = useRef(new Set());
  const triggers = useRef(new Map());
  const addTrigger = useRef(null);
  const focusAfterRemoval = useRef(null);

  useEffect(() => {
    if (!focusAfterRemoval.current) return;
    const { id } = focusAfterRemoval.current;
    focusAfterRemoval.current = null;
    (triggers.current.get(id) || addTrigger.current)?.focus();
  }, [links]);

  function addLink() {
    const id = crypto.randomUUID();
    newLinks.current.add(id);
    updateLinks([...links,{id,title:'Novo link',subtitle:'',url:'https://',icon:'link',customIcon:'',visible:true,featured:false}]);
    setNewId(id);
    setOpenId(id);
  }

  function removeLink(index) {
    const item = links[index];
    newLinks.current.delete(item.id);
    focusAfterRemoval.current = {id:(links[index+1] || links[index-1])?.id};
    if (openId === item.id) setOpenId(null);
    if (newId === item.id) setNewId(null);
    updateLinks(links.filter(link => link.id !== item.id));
  }

  return <>
    <div className="section-intro with-action">
      <div><h1 id="editor-section-heading">Redes e links</h1><p>Organize, destaque ou oculte os links do seu perfil.</p></div>
      <button ref={addTrigger} type="button" className="secondary-button" disabled={links.length >= 30} onClick={addLink}><Plus size={16} aria-hidden="true"/>Adicionar link</button>
    </div>
    {links.length ? <ul className="editor-link-list">
      {links.map((link,index) => <LinkRow key={link.id} link={link} index={index} total={links.length}
        expanded={openId === link.id} focusAddress={newId === link.id}
        autoTitle={newLinks.current.has(link.id) || link.title === linkAddress(link.url).slice(0,60) || (link.title === 'Novo link' && !linkAddress(link.url))}
        onToggle={() => {setNewId(null);setOpenId(current => current === link.id ? null : link.id);}}
        onRemove={() => removeLink(index)} registerTrigger={node => {
          if (node) triggers.current.set(link.id,node);
          else triggers.current.delete(link.id);
        }}
        {...{ updateLink, moveLink, UploadField, onUploadError }}/>)}
    </ul> : <div className="editor-card empty-links">Adicione seu primeiro link para exibi-lo no perfil.</div>}
  </>;
}
