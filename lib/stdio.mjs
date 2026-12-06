import {once} from 'node:events';
import {dispatch,error} from './protocol.mjs';
export async function serve(snapshot,input=process.stdin,output=process.stdout,options={}){
 const emit=async r=>{if(r&&!output.write(JSON.stringify(r)+'\n'))await once(output,'drain');};
 const frameBytes=options.localProject?65536:16384;
 let chunks=[],length=0;
 for await(const buf of input){
  let pos=0;
  while(pos<buf.length){
   const nl=buf.indexOf(10,pos),end=nl<0?buf.length:nl;
   length+=end-pos;if(length>frameBytes){await emit(error(null,-32600,'Frame too large'));return;}
   chunks.push(buf.subarray(pos,end));
   if(nl<0)break;
   let reply;try{reply=await dispatch(JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks,length))),snapshot,options);}catch{reply=error(null,-32700,'Parse error');}
   await emit(reply);chunks=[];length=0;pos=end+1;
  }
 }
 if(length)await emit(error(null,-32700,'Incomplete frame'));
}
