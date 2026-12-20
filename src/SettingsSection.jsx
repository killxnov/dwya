// Shared section geometry for profile settings and site administration.
export default function SettingsSection({ title, description, action, children }) {
  return <div className="settings-section">
    <header className="settings-heading">
      <div><h1 id="editor-section-heading">{title}</h1><p>{description}</p></div>
      {action && <div className="settings-heading-action">{action}</div>}
    </header>
    <div className="settings-panels">{children}</div>
  </div>;
}
