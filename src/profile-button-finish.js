export function getProfileButtonFinish(appearance) {
  const finish = appearance.buttonFinish;
  if (finish === 'glass' || finish === 'matte' || finish === 'metal') return finish;
  return appearance.liquidGlass === false ? 'matte' : 'glass';
}
