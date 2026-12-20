import { useId, useLayoutEffect, useRef } from 'react';
import { ArrowUpRight, ChevronRight, ExternalLink, LogOut, Menu, Moon, PanelLeftClose, PanelLeftOpen, Settings2, Sun, UserRound, X } from 'lucide-react';
import './profile-sidebar.css';

function Identity({ profile, siteAdmin }) {
  const name = siteAdmin ? 'Administração' : profile?.name?.trim() || 'Meu perfil';
  const username = profile?.username?.trim();
  const AvatarIcon = siteAdmin ? Settings2 : UserRound;
  return <div className="editor-sidebar-identity">
    <span className="editor-sidebar-avatar" aria-hidden="true">
      {profile?.avatar ? <img src={profile.avatar} alt="" width="34" height="34"/> : <AvatarIcon size={17}/>}
    </span>
    <span className="editor-sidebar-identity-text editor-sidebar-expandable">
      <strong>{name}</strong>
      <small>{siteAdmin ? 'Gestão do site' : username ? '@' + username : 'Meu espaço'}</small>
    </span>
  </div>;
}

function SidebarContent({ tabs, tab, profile, publication, canAdministerSite, onTabChange, onLogout, editorTheme, onToggleEditorTheme, siteAdmin }) {
  const light = editorTheme === 'light';
  const ThemeIcon = light ? Moon : Sun;
  const themeLabel = light ? 'Tema escuro' : 'Tema claro';
  return <div className="editor-sidebar-content">
    <Identity profile={profile} siteAdmin={siteAdmin}/>
    <div className="editor-sidebar-sections">
      <p className="editor-sidebar-caption editor-sidebar-expandable" aria-hidden="true">Configurações</p>
      <nav aria-label={siteAdmin ? "Seções administrativas" : "Seções do perfil"} className="editor-sidebar-navigation">
        {tabs.map(([id, Icon, title]) => <button key={id} type="button" className="editor-sidebar-link" aria-label={title}
          aria-current={tab === id ? 'page' : undefined} onClick={() => onTabChange(id)}>
          <Icon size={18} aria-hidden="true"/><span className="editor-sidebar-expandable">{title}</span>
          {tab === id && <ChevronRight className="editor-sidebar-arrow editor-sidebar-expandable" size={14} aria-hidden="true"/>}
        </button>)}
      </nav>
    </div>
    <div className="editor-sidebar-actions" aria-label="Ações da conta">
      {siteAdmin && <a className="editor-sidebar-link" href="/perfil" aria-label="Meu perfil">
        <UserRound size={18} aria-hidden="true"/><span className="editor-sidebar-expandable">Meu perfil</span>
      </a>}
      {publication?.username && <a className="editor-sidebar-link" href={'/' + encodeURIComponent(publication.username)} target="_blank" rel="noopener noreferrer"
        aria-label="Abrir meu perfil (abre em nova aba)">
        <ExternalLink size={18} aria-hidden="true"/><span className="editor-sidebar-expandable">Abrir meu perfil</span>
        <ArrowUpRight className="editor-sidebar-arrow editor-sidebar-expandable" size={14} aria-hidden="true"/>
      </a>}
      {canAdministerSite && <a className="editor-sidebar-link" href="/gerenciar-site" aria-label="Administração do site">
        <Settings2 size={18} aria-hidden="true"/><span className="editor-sidebar-expandable">Administração do site</span>
      </a>}
      <button type="button" className="editor-sidebar-link" data-editor-theme-toggle
        aria-label={themeLabel + " do editor"} onClick={onToggleEditorTheme}>
        <ThemeIcon size={18} aria-hidden="true"/><span className="editor-sidebar-expandable">{themeLabel}</span>
      </button>
      {siteAdmin ? <a className="editor-sidebar-link" href="/logout" aria-label="Sair da conta">
        <LogOut size={18} aria-hidden="true"/><span className="editor-sidebar-expandable">Sair da conta</span>
      </a> : <button type="button" className="editor-sidebar-link" data-logout-trigger aria-haspopup="dialog" aria-label="Sair da conta" onClick={onLogout}>
        <LogOut size={18} aria-hidden="true"/><span className="editor-sidebar-expandable">Sair da conta</span>
      </button>}
    </div>
  </div>;
}

export default function ProfileSidebar({
  tabs, tab, profile, publication, canAdministerSite, onTabChange, onLogout, blocked,
  pinned, onTogglePinned, mobileOpen, onMobileOpenChange, editorTheme, onToggleEditorTheme, siteAdmin,
}) {
  const drawerId = useId();
  const drawerTitleId = useId();
  const drawerRef = useRef(null);
  const menuRef = useRef(null);
  const desktopPinRef = useRef(null);
  const mobileOpenRef = useRef(mobileOpen);
  mobileOpenRef.current = mobileOpen;
  const blockedRef = useRef(blocked);
  blockedRef.current = blocked;

  useLayoutEffect(() => {
    const drawer = drawerRef.current;
    if (!drawer) return;
    if (mobileOpen && !blocked && !drawer.open) drawer.showModal();
    else if ((!mobileOpen || blocked) && drawer.open) {
      drawer.close();
      requestAnimationFrame(() => {
        if (!mobileOpenRef.current && !blockedRef.current && menuRef.current?.getClientRects().length) {
          menuRef.current.focus({ preventScroll: true });
        }
      });
    }
  }, [mobileOpen, blocked]);

  useLayoutEffect(() => {
    const query = window.matchMedia('(max-width: 700px)');
    const sync = () => {
      if (!query.matches && mobileOpenRef.current) {
        onMobileOpenChange(false);
        requestAnimationFrame(() => desktopPinRef.current?.focus({ preventScroll: true }));
      }
    };
    query.addEventListener('change', sync);
    return () => query.removeEventListener('change', sync);
  }, [onMobileOpenChange]);

  function trapTab(event) {
    if (event.key !== 'Tab') return;
    const focusable = [...event.currentTarget.querySelectorAll('button:not(:disabled), a[href]')].filter(node => node.getClientRects().length);
    const first = focusable[0], last = focusable.at(-1);
    if ((event.shiftKey && document.activeElement === first) || (!event.shiftKey && document.activeElement === last)) {
      event.preventDefault();
      (event.shiftKey ? last : first)?.focus();
    }
  }

  const spaceLabel = siteAdmin ? 'Administração' : 'Meu espaço';
  const currentTitle = tabs.find(([id]) => id === tab)?.[2] || 'Meu perfil';
  const PinIcon = pinned ? PanelLeftClose : PanelLeftOpen;
  const content = { tabs, tab, profile, publication, canAdministerSite, editorTheme, onToggleEditorTheme, siteAdmin };

  return <>
    <aside className="editor-sidebar" data-pinned={pinned || undefined} inert={blocked || mobileOpen} aria-label={siteAdmin ? "Navegação administrativa" : "Navegação do editor"}>
      <header className="editor-sidebar-title">
        <button ref={desktopPinRef} type="button" className="editor-sidebar-icon-button" data-editor-sidebar-pin aria-pressed={pinned}
          aria-label={pinned ? 'Recolher navegação' : 'Fixar navegação aberta'} onClick={onTogglePinned}>
          <PinIcon size={19} aria-hidden="true"/>
        </button>
        <span className="editor-sidebar-wordmark editor-sidebar-expandable" aria-hidden="true">dwya</span>
      </header>
      <SidebarContent {...content} onTabChange={onTabChange} onLogout={onLogout}/>
    </aside>

    <header className="editor-sidebar-mobile" inert={blocked || mobileOpen}>
      <div className="editor-sidebar-mobile-text">
        <span>{spaceLabel}</span>
        <strong>{currentTitle}</strong>
      </div>
      <button ref={menuRef} type="button" className="editor-sidebar-icon-button" data-editor-sidebar-menu data-logout-trigger
        aria-label="Abrir navegação" aria-haspopup="dialog" aria-expanded={mobileOpen} aria-controls={drawerId} onClick={() => onMobileOpenChange(true)}>
        <Menu size={21} aria-hidden="true"/>
      </button>
    </header>

    <dialog ref={drawerRef} id={drawerId} className="editor-sidebar-drawer" aria-labelledby={drawerTitleId}
      onKeyDown={trapTab} onCancel={event => {event.preventDefault(); onMobileOpenChange(false);}}
      onClose={event => { if (!event.currentTarget.open && mobileOpenRef.current) onMobileOpenChange(false); }}
      onClick={event => { if (event.target === event.currentTarget) onMobileOpenChange(false); }}>
      <div className="editor-sidebar-sheet">
        <header className="editor-sidebar-title">
          <strong id={drawerTitleId}>{spaceLabel}</strong>
          <button autoFocus type="button" className="editor-sidebar-icon-button" data-editor-sidebar-close aria-label="Fechar navegação"
            onClick={() => onMobileOpenChange(false)}><X size={21} aria-hidden="true"/></button>
        </header>
        <SidebarContent {...content}
          onTabChange={id => { onMobileOpenChange(false); onTabChange(id); }}
          onLogout={() => { onMobileOpenChange(false); onLogout(); }}/>
      </div>
    </dialog>
  </>;
}
