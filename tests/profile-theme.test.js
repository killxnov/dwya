import test from 'node:test';
import assert from 'node:assert/strict';
import { getProfileTheme } from '../src/profile-theme.js';

test('owner theme exclusively determines the neutral background and canvas',()=>{
 const oldColors={background:'#678912',lightBackground:'#aabbcc33'};
 assert.deepEqual(getProfileTheme({...oldColors,defaultTheme:'dark'}),{mode:'dark',background:'#000000',canvas:'#151515'});
 assert.deepEqual(getProfileTheme({...oldColors,defaultTheme:'light'}),{mode:'light',background:'#f2f2f2',canvas:'#f2f2f2'});
 assert.equal(getProfileTheme({defaultTheme:'system'}).mode,'dark');
});
