// Existing appearance.gradient is the sole persisted banner shade control.
export const DEFAULT_BANNER_SHADOW=85;
export function bannerShadowValue(value){
  return typeof value==='number'&&Number.isFinite(value)&&value>=0&&value<=100 ? Math.round(value) : DEFAULT_BANNER_SHADOW;
}
