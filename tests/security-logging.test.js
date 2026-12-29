import test from 'node:test';
import assert from 'node:assert/strict';
import { EventEmitter } from 'node:events';
import { securityRequestLog } from '../server/security-logging.js';
function invoke(req,status=403,writer) {
 const res=new EventEmitter(), headers={}, events=[];
 res.statusCode=status;
 res.setHeader=(k,v)=>{headers[k]=v};
 let next=0, ticks=[20,55];
 securityRequestLog({write:writer||((event)=>events.push(event)),now:()=>ticks.shift(),wallTime:()=>0,id:()=> 'synthetic-request-id'})(req,res,()=>next++);
 res.emit('finish');
 return {events,headers,next};
}
test('security logs use static route, generated ID and status without headers, URL, body or user fields',()=>{
 const marker='SENSITIVE-SENTINEL';
 const {events,headers,next}=invoke({route:{path:'/api/login'},method:'POST',url:'/api/login?email='+marker,body:{password:marker},headers:{authorization:marker,cookie:marker},user:{email:marker},ip:marker});
 assert.equal(next,1);assert.equal(headers['X-Request-ID'],'synthetic-request-id');
 assert.deepEqual(events,[{event:'security_request',timestamp:'1970-01-01T00:00:00.000Z',requestId:'synthetic-request-id',method:'POST',route:'/api/login',status:403,durationMs:35}]);
 assert.ok(!JSON.stringify(events).includes(marker));
});
test('public, dynamic and successful read routes do not flood security logs',()=>{
 for(const route of ['/api/profiles/:username','/api/media/:owner/:file','/api/'+ 'SENSITIVE-SENTINEL'])assert.equal(invoke({route:{path:route},method:'GET'},404).events.length,0);
 assert.equal(invoke({route:{path:'/api/me'},method:'GET'},200).events.length,0);
});
test('nonstandard method is redacted and a log sink failure does not break response',()=>{
 assert.equal(invoke({route:{path:'/api/login'},method:'SECRET'},401).events[0].method,'OTHER');
 assert.doesNotThrow(()=>invoke({route:{path:'/api/login'},method:'POST'},500,()=>{throw Error('sink');}));
});

test('moderation logs only static route templates, never reporter or report ID',()=>{
 const marker='PRIVATE-REPORT-SENTINEL';
 const {events}=invoke({route:{path:'/api/admin/reports/:id/detail'},method:'POST',url:'/api/admin/reports/'+marker+'/detail',body:{reporterEmail:marker,password:marker},params:{id:marker},user:{email:marker}},200);
 assert.equal(events[0].route,'/api/admin/reports/:id/detail');
 assert.ok(!JSON.stringify(events).includes(marker));
});
test('age review logs contain only static route metadata; no declaration, target identity or rationale',()=>{
 const marker='PRIVATE-AGE-SENTINEL';
 for(const path of ['/api/auth/age','/api/admin/age-reviews','/api/admin/age-reviews/:ownerId/decision']){
  const {events}=invoke({route:{path},method:'POST',url:'/api/admin/age-reviews/'+marker+'/decision',body:{ageBand:marker,reasonCode:marker,password:marker},params:{ownerId:marker},user:{id:marker}},403);
  assert.equal(events.length,1);assert.equal(events[0].route,path);assert.ok(!JSON.stringify(events).includes(marker));
 }
});
