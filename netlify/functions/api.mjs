'use strict';
import { scrypt } from 'node:crypto';
import { promisify } from 'node:util';
const derive = promisify(scrypt);
async function credentials(action, input) {
  const data = { ...input };
  delete data.proof;
  delete data.oldProof;
  if (['login', 'saveAdmin', 'changePassword'].includes(action)) {
    const hash = async (v) =>
      typeof v === 'string' && v.length <= 200
        ? (
            await derive(v, 'PNN/v3/password', 32, { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 })
          ).toString('hex')
        : '';
    if (action === 'changePassword') data.oldProof = await hash(data.oldPassword);
    data.proof = await hash(action === 'changePassword' ? data.newPassword : data.password);
  }
  return data;
}


const version='5.0.0', build='pnn5-20261225a', gas='pnn5-gas-20261225a';
const ACTIONS = new Set(
  'health getDisplay revokeAdmin getActiveEvent getAttendees getStudentById saveAttendance getImage login sessionInfo logout changePassword getDashboard getEvents getStudents getDepartments getReport getLiveRoster getAuditLogs getSettings getAnnouncements getPrivateImage saveEvent copyEvent selectEvent openEvent closeEvent archiveEvent saveStudent importStudents bulkStudents saveDepartment updateAttendanceStatus saveAnnouncement uploadImage saveSettings diagnostics createBackup getAdmins saveAdmin'.split(
    ' ',
  ),
);
const STATUS = {
  AUTH: 401,
  FORBIDDEN: 403,
  NOT_FOUND: 404,
  RATE_LIMIT: 429,
  CONFLICT: 409,
  VALIDATION: 400,
  INTERNAL: 500,
  BUSY: 503, SCHEMA:503, NOT_CONFIGURED:503, VERSION:409, EVENT_CHANGED:409, REVERIFY:409,
  DUPLICATE:409, CLOSED:409, NOT_ELIGIBLE:403, SIMILAR:409, INTEGRITY:503, CONFIG:503,
};
function imageSignature(b,mime){
  return mime==='image/jpeg'?b.length>3&&b[0]===255&&b[1]===216&&b[2]===255:
    mime==='image/png'?b.subarray(0,8).toString('hex')==='89504e470d0a1a0a':
    mime==='image/webp'&&b.subarray(0,4).toString()==='RIFF'&&b.subarray(8,12).toString()==='WEBP';
}
const headers = {
  'Content-Type': 'application/json; charset=utf-8',
  'Cache-Control': 'no-store',
  'X-Content-Type-Options': 'nosniff',
};
function reply(status, data) {
  return { statusCode: status, headers, body: JSON.stringify(data) };
}
function err(status, errorCode, message) {
  return reply(status, {
    success: false,
    message,
    data: null,
    errorCode,
    error: {code:errorCode,message},
    proxyVersion:version,
    timestamp: new Date().toISOString(),
  });
}
const aliases={bootstrap:'getActiveEvent',checkin:'saveAttendance',admin:'getDashboard',list:'getAttendees',live:'getDisplay'};
export async function routeRequest(event) {
  const originalPath=event.path||'';
  const pathname=originalPath.split('?')[0];
  let route=pathname.replace(/^\/\.netlify\/functions\/api\/?/,'').replace(/^\/api\/?/,'');
  if(route.startsWith('/media/')) route=route.slice(1);
  let media=null;
  if(route.startsWith('media/')) {
    const slot=route.slice(6);
    if(!['logo','cover','background'].includes(slot)) return err(404,'NOT_FOUND','ไม่พบรูปภาพ');
    if(event.httpMethod!=='GET') return err(405,'METHOD','รองรับ GET เท่านั้น');
    const v=event.queryStringParameters?.v||'';
    if(!/^img:[a-zA-Z0-9-]{1,100}$/.test(v)) return err(400,'VALIDATION','ระบุเวอร์ชันรูปภาพ');
    media={slot,ref:v}; route='getImage';
    event={...event,httpMethod:'POST',headers:{...event.headers,'x-pnn-client':'5'},body:JSON.stringify({action:'pnn5',command:'getImage',data:media,version,build})};
  }
  if(route && route!=='health' && !ACTIONS.has(aliases[route]||route)) return err(404,'NOT_FOUND','ไม่พบ API');

  if (event.httpMethod === 'GET' && route==='health')
    event = {
      ...event,
      headers: { ...event.headers, 'x-pnn-client': '5' },
      httpMethod: 'POST',
      body: JSON.stringify({ action: 'pnn5', command: 'health', version, build }),
    };
  if (event.httpMethod !== 'POST') return err(405, 'METHOD', 'รองรับ POST เท่านั้น');
  if (!event.body || event.isBase64Encoded || Buffer.byteLength(event.body, 'utf8') > 1000000)
    return err(413, 'VALIDATION', 'คำขอมีขนาดใหญ่เกินกำหนด');
  if (!process.env.GAS_WEB_APP_URL) return err(503,'MISSING_GAS_WEB_APP_URL','Netlify ไม่พบ GAS_WEB_APP_URL');
  if (!process.env.GAS_API_KEY) return err(503,'MISSING_API_KEY','Netlify ไม่พบ GAS_API_KEY');
  let body;
  try {
    body = JSON.parse(event.body);
  } catch {
    return err(400, 'VALIDATION', 'JSON ไม่ถูกต้อง');
  }
  if (body?.action === 'pnn5') body.action = body.command;
  else if (body?.version) return err(409, 'VERSION', 'โหลดระบบใหม่อีกครั้ง');
  if (
    !body ||
    !ACTIONS.has(body.action) ||
    (body.data && (typeof body.data !== 'object' || Array.isArray(body.data)))
  )
    return err(400, 'VALIDATION', 'คำสั่งไม่ถูกต้อง');
  if (route && (aliases[route]||route)!==body.action) return err(400,'VALIDATION','เส้นทางและคำสั่ง API ไม่ตรงกัน');
  if (body.version !== version || body.build !== build)
    return err(409, 'VERSION', 'กรุณาโหลดหน้าใหม่และตรวจสอบเวอร์ชัน Netlify');
  if (
    event.headers?.['x-pnn-client'] !== '5' ||
    (!media && route!=='health' && event.headers?.['sec-fetch-site'] && event.headers['sec-fetch-site'] !== 'same-origin')
  )
    return err(403, 'FORBIDDEN', 'กรุณาใช้หน้าเว็บของระบบ');
  const token =
    (media ? '' : (event.headers?.cookie || '')).match(/(?:^|; *)__Host-pnn5=([a-f0-9-]{40,150})(?:;|$)/i)?.[1] || '';
  let url;
  try {
    url = new URL(process.env.GAS_WEB_APP_URL);
    if (url.protocol !== 'https:' || url.hostname !== 'script.google.com' || url.username || url.password || url.search || url.hash || !/^\/macros\/s\/[A-Za-z0-9_-]+\/exec$/.test(url.pathname))
      throw Error();
  } catch {
    return err(503, 'NOT_CONFIGURED', 'GAS_WEB_APP_URL ต้องเป็น URL /exec ของ Apps Script');
  }
  if(body.action==='uploadImage') {
    const d=body.data||{};
    if(typeof d.base64!=='string'||d.base64.length>700000||! /^[A-Za-z0-9+/]+={0,2}$/.test(d.base64)||
       !imageSignature(Buffer.from(d.base64,'base64'),d.mime)||Buffer.from(d.base64,'base64').length>512000)
      return err(400,'VALIDATION','ไฟล์ภาพไม่ตรงชนิดหรือเกิน 500 KB');
  }
  const ip = event.headers?.['x-nf-client-connection-ip'] || 'unknown';
  try {
    const signal=AbortSignal.timeout(24000);
    let r = await fetch(url, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        action: 'v5',
        version,
        gas,
        command: body.action,
        data: await credentials(body.action, body.data || {}),
        token,
        key: process.env.GAS_API_KEY,
        ip,
      }),
      signal,
      redirect: 'manual',
    });
    // GAS ContentService returns an HTTPS redirect to a one-time response URL.
    // Never forward the request body, secret or session token to a redirect target.
    if ([301,302,303].includes(r.status)) {
      const next=new URL(r.headers.get('location'),url);
      if(next.protocol!=='https:' || next.hostname!=='script.googleusercontent.com'||next.username||next.password)
        return err(502,'UPSTREAM','ปลายทาง Redirect ไม่ถูกต้อง');
      r=await fetch(next,{method:'GET',signal,redirect:'error'});
    }
    if (!r.ok) return err(502, 'UPSTREAM', 'เซิร์ฟเวอร์ฐานข้อมูลไม่ตอบสนอง');
    let j;
    try {
      j = await r.json();
    } catch {
      return err(502, 'UPSTREAM', 'Apps Script ส่งข้อมูลไม่ถูกต้อง ตรวจสอบการ Deploy');
    }
    if (j?.version !== version || j?.gas !== gas)
      return err(409, 'VERSION', 'กรุณาเผยแพร่ Apps Script เวอร์ชันเดียวกับ Netlify แล้วโหลดใหม่');
    if (typeof j.success !== 'boolean' || typeof j.message !== 'string' || typeof j.timestamp !== 'string')
      return err(502, 'UPSTREAM', 'รูปแบบ API จาก Apps Script ไม่ตรงกัน');
    if (body.action === 'health' && j.success) {
      if(!j.data||typeof j.data!=='object') return err(502,'UPSTREAM','ข้อมูลสถานะไม่ถูกต้อง');
      Object.assign(j.data,{build,frontend:version,proxy:version,environment:true,versionMismatch:false});
    }
    if(media && j.success) {
      const mime=j.data?.mime; const value=j.data?.base64;
      if(!['image/jpeg','image/png','image/webp'].includes(mime)||typeof value!=='string'||value.length>700000)
        return err(502,'UPSTREAM','รูปภาพจากเซิร์ฟเวอร์ไม่ถูกต้อง');
      const bytes=Buffer.from(value,'base64');
      if(bytes.length>512000||!imageSignature(bytes,mime)) return err(502,'UPSTREAM','ข้อมูลภาพไม่ถูกต้อง');
      return {statusCode:200,isBase64Encoded:true,body:bytes.toString('base64'),headers:{
        'Content-Type':mime,'X-Content-Type-Options':'nosniff',
        'Cache-Control':'public, max-age=300','Netlify-CDN-Cache-Control':'public, s-maxage=300',
        'Netlify-Vary':'query=v'}};
    }
    let cookie;
    if (j.success && body.action === 'login') {
      cookie = j.data.token;
      if(typeof cookie!=='string'||! /^[a-f0-9-]{40,150}$/i.test(cookie)) return err(502,'UPSTREAM','เซสชันไม่ถูกต้อง');
      j.data.token = 'signed-in';
    } else if (
      (j.success && ['logout', 'changePassword'].includes(body.action)) ||
      (j.errorCode === 'AUTH' && body.action !== 'changePassword')
    )
      cookie = '';
    const response = reply(j.success ? 200 : STATUS[j.errorCode] || 400, {
      proxyVersion: version,
      success: j.success,
      message: j.message,
      data: j.success ? j.data : null,
      errorCode: j.errorCode || null,
      error: j.success?null:{code:j.errorCode||'INTERNAL',message:j.message},
      timestamp: j.timestamp,
    });
    if (cookie !== undefined)
      response.headers = {
        ...headers,
        'Set-Cookie':
          '__Host-pnn5=' +
          cookie +
          '; Path=/; Max-Age=' +
          (cookie ? 21600 : 0) +
          '; Secure; HttpOnly; SameSite=Strict',
      };
    return response;
  } catch (e) {
    if(e?.name==='TimeoutError'||e?.name==='AbortError') return err(504,'TIMEOUT','ฐานข้อมูลตอบกลับช้า กรุณาลองใหม่');
    return err(502, 'OFFLINE', 'ไม่สามารถเชื่อมต่อ Apps Script ได้ กรุณาลองอีกครั้ง');
  }
}
// Native Netlify Request/Response entry point. The named handler is shared with local tests.
export default async function(request, context) {
  const u=new URL(request.url);
  const headers=Object.fromEntries(request.headers);
  if(context?.ip) headers['x-nf-client-connection-ip']=context.ip;
  let body='';
  if(request.method==='POST') {
    const length=Number(request.headers.get('content-length')||0);
    if(length>1000000) return new Response(JSON.stringify({success:false,data:null,error:{code:'VALIDATION',message:'คำขอมีขนาดใหญ่เกินกำหนด'}}),{status:413,headers:{'content-type':'application/json','cache-control':'no-store'}});
    try {
      const reader=request.body?.getReader();const chunks=[];let total=0;
      if(reader) for(;;){
        const {value,done}=await reader.read();if(done)break;
        total+=value.byteLength;
        if(total>1000000){await reader.cancel();const e=err(413,'VALIDATION','คำขอมีขนาดใหญ่เกินกำหนด');return new Response(e.body,{status:e.statusCode,headers:e.headers});}
        chunks.push(Buffer.from(value));
      }
      body=Buffer.concat(chunks).toString('utf8');
    } catch (_) {const e=err(400,'VALIDATION','อ่านข้อมูลคำขอไม่ได้');return new Response(e.body,{status:e.statusCode,headers:e.headers});}
  }
  const res=await routeRequest({httpMethod:request.method,path:u.pathname,queryStringParameters:Object.fromEntries(u.searchParams),headers,body});
  return new Response(res.isBase64Encoded ? Buffer.from(res.body,'base64') : res.body,{status:res.statusCode,headers:res.headers});
}
