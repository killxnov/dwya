import test from 'node:test';
import assert from 'node:assert/strict';
import { readEditorTheme, storeEditorTheme } from '../src/editor-theme.js';

test('editor theme defaults to dark and round-trips without touching public preferences',()=>{
 const data=new Map([['primordial-theme','dark']]);
 const storage={getItem:key=>data.get(key),setItem:(key,value)=>data.set(key,value)};
 assert.equal(readEditorTheme(storage),'dark');
 storeEditorTheme(storage,'light');
 assert.equal(readEditorTheme(storage),'light');
 assert.equal(data.get('primordial-theme'),'dark');
 storeEditorTheme(storage,'system');
 assert.equal(readEditorTheme(storage),'dark');
});

test('unavailable editor preference storage fails safely',()=>{
 const denied={getItem(){throw Error();},setItem(){throw Error();}};
 assert.equal(readEditorTheme(denied),'dark');
 assert.doesNotThrow(()=>storeEditorTheme(denied,'light'));
});
