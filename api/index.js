import app from '../server/cloud.js';
export default function handler(req,res){
 const url=new URL(req.url,'http://localhost');
 const route=req.query?.route||url.searchParams.get('route');
 if(route){url.searchParams.delete('route');req.url='/api/'+(Array.isArray(route)?route.join('/'):route)+(url.search?'?'+url.searchParams.toString():'');}
 return app(req,res);
}
export const config={api:{bodyParser:false}};
