const themes=Object.freeze({
 dark:Object.freeze({mode:'dark',background:'#000000',canvas:'#151515'}),
 light:Object.freeze({mode:'light',background:'#f2f2f2',canvas:'#f2f2f2'}),
});

export function getProfileTheme(appearance) {
 return appearance?.defaultTheme==='light'?themes.light:themes.dark;
}
