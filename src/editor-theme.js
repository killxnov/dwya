const EDITOR_THEME_KEY = 'dwya-editor-theme';

export function readEditorTheme(storage) {
 try { return storage?.getItem(EDITOR_THEME_KEY) === 'light' ? 'light' : 'dark'; }
 catch { return 'dark'; }
}

export function storeEditorTheme(storage, theme) {
 try { storage?.setItem(EDITOR_THEME_KEY, theme === 'light' ? 'light' : 'dark'); }
 catch { /* The theme still applies in this tab if storage is unavailable. */ }
}
