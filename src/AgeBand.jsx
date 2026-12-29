import { useId } from 'react';
import './age-policy.css';

const choices=[['under16','Menos de 16 anos'],['age16','16 anos'],['age17','17 anos'],['adult','18 anos ou mais']];

export default function AgeBand({value,onChange,disabled=false}){
  const id=useId();
  return <fieldset className="age-band" disabled={disabled} aria-describedby={id}>
    <legend>Qual é sua faixa etária?</legend>
    <p id={id}>Usamos esta informação para aplicar proteções adequadas. Ela não aparece no seu perfil.</p>
    <div className="age-band-options">{choices.map(([key,label])=><label key={key}>
      <input type="radio" name={id} value={key} checked={value===key} onChange={()=>onChange(key)}/>
      <span>{label}</span></label>)}</div>
  </fieldset>;
}