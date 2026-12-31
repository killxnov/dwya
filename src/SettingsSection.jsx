// Shared section geometry for profile settings and site administration.
export default function SettingsSection({ title, description, action, children, compact = false }) {
  return <div className="settings-section">
    {compact ? <><h1 id="editor-section-heading" className="sr-only">{title}</h1>{action && <div className="settings-heading-action settings-heading-action--standalone">{action}</div>}</> : <header className="settings-heading">
      <div><h1 id="editor-section-heading">{title}</h1><p>{description}</p></div>
      {action && <div className="settings-heading-action">{action}</div>}
    </header>}
    <div className="settings-panels">{children}</div>
  </div>;
}
