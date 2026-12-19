import http from 'node:http';
import { randomBytes, createCipheriv, createDecipheriv, timingSafeEqual } from 'node:crypto';
import { readFile, writeFile, mkdir, rename } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';

const port = Number(process.env.PORT || 18742);
const origin = 'http://127.0.0.1:' + port;
const directory = process.env.MP_DATA_DIR || path.join(os.homedir(), 'Library/Application Support/MP-Panel');
await mkdir(directory, { recursive:true, mode:0o700 });
async function secret(name) {
  const file = path.join(directory,name);
  try { await writeFile(file,randomBytes(32),{flag:'wx',mode:0o600}); }
  catch(e) { if(e.code!=='EEXIST') throw e; }
  return readFile(file);
}
const master = await secret('master');
const password = (await secret('login')).toString('base64url');
const sessions = new Map();
const tokenFile = path.join(directory,'market.enc');
function seal(key) {
  const iv=randomBytes(12), c=createCipheriv('aes-256-gcm',master,iv);
  const encrypted=Buffer.concat([c.update(key,'utf8'),c.final()]);
  return Buffer.concat([iv,c.getAuthTag(),encrypted]);
}
async function storedKey() {
  const blob=await readFile(tokenFile);
  const c=createDecipheriv('aes-256-gcm',master,blob.subarray(0,12));
  c.setAuthTag(blob.subarray(12,28));
  return Buffer.concat([c.update(blob.subarray(28)),c.final()]).toString();
}
async function market(key,campaign,token,dates) {
  const url=new URL('https://api.partner.market.yandex.ru/v2/campaigns/'+campaign+'/stats/orders');
  url.searchParams.set('limit','200');
  if(token) url.searchParams.set('pageToken',token);
  const resp=await fetch(url,{method:'POST',headers:{'Api-Key':key,'Content-Type':'application/json'},body:JSON.stringify(dates),signal:AbortSignal.timeout(25000),redirect:'error'});
  if(!resp.ok) throw Error('Маркет вернул HTTP '+resp.status+'. Проверьте Campaign ID, права ключа и лимиты API.');
  const data=await resp.json();
  if(!Array.isArray(data.result?.orders)) throw Error('Маркет вернул неожиданный формат заказа.');
  return data.result;
}
async function totals(key,campaign) {
  const today=new Intl.DateTimeFormat('en-CA',{timeZone:'Europe/Moscow',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
  const days=Array.from({length:7},(_,i)=>new Date(Date.parse(today+'T12:00:00Z')-(6-i)*86400000).toISOString().slice(0,10));
  const counts=Object.fromEntries(days.map(day=>[day,0]));
  const seen=new Set(),pages=new Set();
  let next='';
  do {
    if(pages.has(next)) throw Error('Маркет повторил страницу. Повторите загрузку.');
    pages.add(next);
    const data=await market(key,campaign,next,{dateFrom:days[0],dateTo:days[6]});
    for(const order of data.orders) {
      const day=String(order.creationDate).slice(0,10);
      if(!Object.hasOwn(counts,day)||order.id==null) throw Error('Дата или номер заказа отсутствуют в ожидаемом периоде.');
      if(!seen.has(order.id)){ counts[day]++; seen.add(order.id); }
    }
    next=data.paging?.nextPageToken;
  } while(next);
  return {campaign,counts};
}
const limited=new Map();
const server=http.createServer(async(req,res)=>{
 const send=(status,data)=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store'});res.end(JSON.stringify(data));};
 if(req.headers.host!==new URL(origin).host)return send(403,{error:'Недопустимый адрес.'});
 res.setHeader('X-Frame-Options','DENY');
 res.setHeader('Referrer-Policy','no-referrer');
 res.setHeader('X-Content-Type-Options','nosniff');
 if(req.method==='GET'&&req.url==='/'){
   res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store'});res.end(await readFile(new URL('./market.html',import.meta.url)));return;
 }
 if(req.method!=='POST'||req.headers.origin!==origin||req.headers['content-type']!=='application/json')return send(403,{error:'Запрос отклонён.'});
 try {
   let body='';for await(const chunk of req){body+=chunk;if(body.length>10000)return send(413,{error:'Слишком длинное значение.'});}
   const input=JSON.parse(body);
   if(req.url==='/login'){
     if((limited.get('attempts')||0)>=10)return send(429,{error:'Повторите через минуту.'});
     const value=Buffer.from(String(input.password||''));
     if(value.length!==password.length||!timingSafeEqual(value,Buffer.from(password))){
       limited.set('attempts',(limited.get('attempts')||0)+1);return send(401,{error:'Проверьте код входа.'});
     }
     const id=randomBytes(32).toString('hex');sessions.set(id,Date.now()+3600000);
     res.setHeader('Set-Cookie','mp_market='+id+'; HttpOnly; SameSite=Strict; Path=/; Max-Age=3600');
     return send(200,{ok:true});
   }
   const sid=(req.headers.cookie||'').match(/(?:^|; )mp_market=([a-f0-9]{64})(?:;|$)/)?.[1];
   if(!(sessions.get(sid)>Date.now()))return send(401,{error:'Введите код входа.'});
   if(req.url!=='/orders')return send(404,{error:'Неизвестный маршрут.'});
   const campaign=String(input.campaign||'');
   if(!/^[1-9][0-9]{0,18}$/.test(campaign))return send(400,{error:'Нужен числовой Campaign ID.'});
   const supplied=String(input.key||'').trim();
   const result=await totals(supplied||await storedKey(),campaign);
   if(supplied){const temp=tokenFile+'.'+randomBytes(6).toString('hex');await writeFile(temp,seal(supplied),{mode:0o600});await rename(temp,tokenFile);}
   send(200,result);
 } catch(e){send(400,{error:e.code==='ENOENT'?'Сначала введите ключ магазина.':e.message.startsWith('Маркет')?e.message:'Не удалось загрузить отчёт. Проверьте соединение и параметры.'});}
});
setInterval(()=>{limited.clear();for(const [id,end] of sessions)if(end<Date.now())sessions.delete(id);},60000).unref();
server.listen(port,'127.0.0.1',()=>console.log('Откройте '+origin+'\nКод входа: '+password));
