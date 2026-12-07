const http=require("http"),crypto=require("crypto");
const APP_ID=process.env.JAAS_APP_ID||"";
let KID=process.env.JAAS_KEY_ID||"";
if(KID&&!KID.includes("/"))KID=APP_ID+"/"+KID;
const PK=(process.env.JAAS_PRIVATE_KEY||"").replace(/\\n/g,"\n").trim();
const ORIGINS=["https://mumuhammadshamsherali123-arch.github.io"];
const ROOM_RE=/^[A-Z0-9-]{6,40}$/;
const b64u=b=>Buffer.from(b).toString("base64").replace(/=/g,"").replace(/\+/g,"-").replace(/\//g,"_");
const secret=crypto.createHash("sha256").update(PK||"unset").digest();
const hostKeyFor=room=>crypto.createHmac("sha256",secret).update(room).digest("hex").slice(0,32);
function makeCode(){const a="ABCDEFGHJKLMNPQRSTUVWXYZ23456789";const r=crypto.randomBytes(8);let s="";for(const x of r)s+=a[x%a.length];return "NOOR-"+s.slice(0,4)+"-"+s.slice(4)}
function sign(room,name,mod){
 const now=Math.floor(Date.now()/1000);
 const h={alg:"RS256",typ:"JWT",kid:KID};
 const p={aud:"jitsi",iss:"chat",sub:APP_ID,room,iat:now,nbf:now-10,exp:now+7200,
  context:{user:{id:crypto.randomBytes(8).toString("hex"),name,moderator:!!mod,avatar:"",email:""},
   features:{recording:!!mod,livestreaming:false,transcription:false,"outbound-call":false,"sip-outbound-call":false,"file-upload":true,"list-visitors":false,flip:false}}};
 const data=b64u(JSON.stringify(h))+"."+b64u(JSON.stringify(p));
 const sig=crypto.createSign("RSA-SHA256").update(data).sign(PK);
 return data+"."+b64u(sig);
}
const hits=new Map();
function limited(ip){const n=Date.now(),a=(hits.get(ip)||[]).filter(t=>n-t<60000);a.push(n);hits.set(ip,a);return a.length>30}
function send(res,code,obj,origin){
 const h={"Content-Type":"application/json"};
 if(ORIGINS.includes(origin)){h["Access-Control-Allow-Origin"]=origin;h["Vary"]="Origin";h["Access-Control-Allow-Headers"]="Content-Type";h["Access-Control-Allow-Methods"]="POST,GET,OPTIONS"}
 res.writeHead(code,h);res.end(JSON.stringify(obj));
}
http.createServer((req,res)=>{
 const origin=req.headers.origin||"";
 const ip=(req.headers["x-forwarded-for"]||req.socket.remoteAddress||"").split(",")[0].trim();
 if(req.method==="OPTIONS")return send(res,204,{},origin);
 if(req.method==="GET")return send(res,200,{ok:true,configured:!!(APP_ID&&KID&&PK.includes("PRIVATE KEY"))},origin);
 if(req.method!=="POST")return send(res,405,{error:"method"},origin);
 if(limited(ip))return send(res,429,{error:"too many requests"},origin);
 let body="";
 req.on("data",c=>{body+=c;if(body.length>2048)req.destroy()});
 req.on("end",()=>{
  let j={};try{j=JSON.parse(body||"{}")}catch(e){return send(res,400,{error:"bad json"},origin)}
  if(!(APP_ID&&KID&&PK.includes("PRIVATE KEY")))return send(res,503,{error:"not configured"},origin);
  try{
   if(req.url==="/create"){const room=makeCode();return send(res,200,{room,hostKey:hostKeyFor(room)},origin)}
   if(req.url==="/token"){
    const room=String(j.room||"").toUpperCase();
    if(!ROOM_RE.test(room))return send(res,400,{error:"bad room"},origin);
    const name=String(j.name||"مہمان").slice(0,40);
    const mod=typeof j.hostKey==="string"&&j.hostKey.length===32&&crypto.timingSafeEqual(Buffer.from(j.hostKey),Buffer.from(hostKeyFor(room)));
    return send(res,200,{jwt:sign(room,name,mod),moderator:mod},origin);
   }
   send(res,404,{error:"not found"},origin);
  }catch(e){send(res,500,{error:"server"},origin)}
 });
}).listen(process.env.PORT||3000);
