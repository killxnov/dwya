import { useEffect, useId, useRef, useState } from 'react';
import { Check, ChevronDown } from 'lucide-react';
import './editor-color.css';

const hexPattern = /^#?([a-f\d]{6})([a-f\d]{2})?$/i;
const clamp = (value, min, max) => Math.max(min, Math.min(max, value));
const byte = number => Math.round(number).toString(16).padStart(2, '0');
function readHex(value) {
  const match = String(value).trim().match(hexPattern);
  return match ? '#' + match[1].toUpperCase() + (match[2]?.toUpperCase() === 'FF' ? '' : match[2]?.toUpperCase() || '') : null;
}

function toHsl(hex) {
  const [r, g, b] = [1, 3, 5].map(offset => parseInt(hex.slice(offset, offset + 2), 16) / 255);
  const max = Math.max(r, g, b), min = Math.min(r, g, b), d = max - min;
  const l = (max + min) / 2;
  let h = 0, s = 0;
  if (d) {
    s = d / (1 - Math.abs(2 * l - 1));
    h = (max === r ? (g - b) / d : max === g ? (b - r) / d + 2 : (r - g) / d + 4) * 60;
    if (h < 0) h += 360;
  }
  return { h, s: s * 100, l: l * 100 };
}

function fromHsl({ h, s, l }, alpha) {
  const light = l / 100, a = s / 100 * Math.min(light, 1 - light);
  const channel = n => {
    const k = (n + h / 30) % 12;
    return byte(clamp(light - a * Math.max(-1, Math.min(k - 3, 9 - k, 1)), 0, 1) * 255);
  };
  return ('#' + channel(0) + channel(8) + channel(4) + (alpha === 255 ? '' : byte(alpha))).toUpperCase();
}

function Slider({ label, value, max, unit, onChange, track }) {
  const id = useId();
  const shown = Math.round(value);
  return (
    <label className="editor-color-slider" htmlFor={id}>
      <span>{label}<output aria-hidden="true">{shown}{unit}</output></span>
      <input id={id} type="range" min="0" max={max} value={shown}
        aria-label={label} aria-valuetext={shown + unit}
        onChange={event => onChange(Number(event.target.value))}
        style={{ '--range-progress': (shown / max) * 100 + '%', '--editor-color-track': track }} />
    </label>
  );
}

export default function EditorColor({ label, value, onChange }) {
  const id = useId();
  const root = useRef(null), trigger = useRef(null);
  const normalized = readHex(value) || '#000000';
  const alpha = normalized.length === 9 ? parseInt(normalized.slice(7), 16) : 255;
  const opacity = Math.round((alpha / 255) * 100);
  const opaque = normalized.slice(0, 7);
  const [open, setOpen] = useState(false);
  const [entry, setEntry] = useState(null);
  const [badHex, setBadHex] = useState(false);
  const [memory, setMemory] = useState(null);
  const hsl = memory?.source === normalized ? memory.hsl : toHsl(normalized);

  useEffect(() => {
    if (!open) return;
    function dismissOutside(event) {
      if (!root.current?.contains(event.target)) {
        setOpen(false);
        setEntry(null);
        setBadHex(false);
      }
    }
    document.addEventListener('click', dismissOutside);
    document.addEventListener('focusin', dismissOutside);
    return () => {
      document.removeEventListener('click', dismissOutside);
      document.removeEventListener('focusin', dismissOutside);
    };
  }, [open]);

  function update(changes, nextAlpha = alpha) {
    const nextHsl = { ...hsl, ...changes };
    const next = Object.keys(changes).length
      ? fromHsl(nextHsl, nextAlpha)
      : opaque + (nextAlpha === 255 ? '' : byte(nextAlpha).toUpperCase());
    setMemory({ source: next, hsl: nextHsl });
    setEntry(null);
    setBadHex(false);
    onChange(next);
  }

  function commitHex() {
    if (entry === null) return;
    const nextColor = readHex(entry);
    if (!nextColor) {
      setBadHex(true);
      return;
    }
    // A six-digit entry changes the color only; opacity stays as set on the slider.
    const includesAlpha = entry.trim().replace(/^#/, '').length === 8;
    const next = !includesAlpha && alpha !== 255 ? nextColor + byte(alpha).toUpperCase() : nextColor;
    setEntry(null);
    setBadHex(false);
    setMemory(null);
    onChange(next);
  }

  return (
    <div className="editor-color" ref={root} onKeyDown={event => {
      if (event.key !== 'Escape' || !open) return;
      event.stopPropagation();
      event.preventDefault();
      setOpen(false);
      setEntry(null);
      setBadHex(false);
      trigger.current?.focus();
    }}>
      <span className="editor-color-label" id={id + '-label'}>{label}</span>
      <button className="editor-color-trigger" type="button" ref={trigger}
        aria-expanded={open} aria-controls={id + '-panel'} aria-labelledby={id + '-label ' + id + '-summary'}
        onClick={() => { setOpen(!open); setEntry(null); setBadHex(false); }}>
        <span className="editor-color-swatch" style={{ '--editor-swatch': normalized }} aria-hidden="true" />
        <span className="editor-color-summary" id={id + '-summary'}>{opaque}<small>{opacity}%</small></span>
        <ChevronDown size={15} aria-hidden="true" />
      </button>
      <div className="editor-color-panel" id={id + '-panel'} role="group" aria-labelledby={id + '-label'} hidden={!open}>
        <div className="editor-color-sample" style={{ '--editor-swatch': normalized }} aria-hidden="true" />
        <Slider label="Matiz" value={hsl.h} max={360} unit="°" onChange={h => update({ h })}
          track="linear-gradient(90deg, #f00, #ff0, #0f0, #0ff, #00f, #f0f, #f00)" />
        <Slider label="Saturação" value={hsl.s} max={100} unit="%" onChange={s => update({ s })}
          track={'linear-gradient(90deg, #808080, hsl(' + hsl.h + ' 100% 50%))'} />
        <Slider label="Luminosidade" value={hsl.l} max={100} unit="%" onChange={l => update({ l })}
          track={'linear-gradient(90deg, #000, hsl(' + hsl.h + ' ' + hsl.s + '% 50%), #fff)'} />
        <Slider label="Opacidade" value={opacity} max={100} unit="%" onChange={n => update({}, Math.round(n * 255 / 100))}
          track={'linear-gradient(90deg, transparent, ' + opaque + ')'} />
        <label className="editor-color-hex-label" htmlFor={id + '-hex'}>HEX</label>
        <div className="editor-color-hex-row">
          <input className="editor-color-hex" type="text" id={id + '-hex'}
            maxLength={9} spellCheck={false} autoComplete="off" autoCapitalize="characters"
            value={entry ?? normalized} aria-invalid={badHex || undefined}
            aria-describedby={badHex ? id + '-error' : undefined}
            onChange={event => { setEntry(event.target.value); setBadHex(false); }}
            onKeyDown={event => {
              if (event.key === 'Enter') {
                event.preventDefault();
                commitHex();
              }
            }} />
          <button className="editor-color-hex-apply" type="button" aria-label="Aplicar código HEX"
            onClick={commitHex} disabled={entry === null}><Check size={16} aria-hidden="true" /></button>
        </div>
        {badHex && <small className="editor-color-error" id={id + '-error'} role="alert">Use 6 ou 8 dígitos hexadecimais.</small>}
      </div>
    </div>
  );
}