import {readFileSync,writeFileSync,existsSync,copyFileSync,renameSync} from 'node:fs'
import {join} from 'node:path'
import {homedir} from 'node:os'
import {execFileSync} from 'node:child_process'
import {strict as assert} from 'node:assert'
import {createHash} from 'node:crypto'
const read=p=>readFileSync(p,'utf8').replaceAll('\r\n','\n')
const payload={"before":"ac5d8928f51cdb79e76baee0088b814a2516e0ee534dac94ce8214c2f8fd954b","after":"523645aa971776ea5104c7bfae888ef3f403a8b58bf0f2b176aa33be648c3a0d","patch":[["import {menuRelay} from './menu-relay.js'\n","import {menuRelay} from './menu-relay.js'\nimport {storeAccount} from './store-account.js'\nprocess.umask(0o077)\n"],["const menuInbox=mirror?menuRelay(dir):null\n","const menuInbox=mirror?menuRelay(dir):null\nconst accounts=mirror?storeAccount(dir):null\n"],[" const token=req.headers.authorization?.replace(/^Bearer /,'');const user=demo?(!preview||token===access?{role:'owner',name:'演示店主'}:null):token&&config.users?.find(x=>x.hash===sha(token));check(user,'请使用设备凭证登录',401)\n"," const token=req.headers.authorization?.replace(/^Bearer /,'');const user=demo?(!preview||token===access?{role:'owner',name:'演示店主'}:null):token&&(config.users?.find(x=>x.hash===sha(token))||accounts?.resolve(token))\n if(accounts&&path.startsWith('/api/account/')){\n  res.setHeader('X-Store-Account','1')\n  return json(await accounts.handle(req,path,user,!!s,token))\n }\n check(user,'请使用设备凭证登录',401)\n"]],"module":"import {DatabaseSync} from 'node:sqlite'\nimport {randomBytes,scrypt,timingSafeEqual} from 'node:crypto'\nimport {promisify} from 'node:util'\nimport {join} from 'node:path'\nimport {check,sha} from './db.js'\n\nconst derive=promisify(scrypt)\nconst validId=id=>typeof id==='string'&&/^[A-Za-z0-9_-]{43}$/.test(id)\nexport function storeAccount(dir){\n const db=new DatabaseSync(join(dir,'store-account.sqlite'))\n db.exec(`CREATE TABLE IF NOT EXISTS account(id INTEGER PRIMARY KEY CHECK(id=1),aliases TEXT,salt BLOB,verifier BLOB);\n CREATE TABLE IF NOT EXISTS sessions(hash TEXT PRIMARY KEY,expires INTEGER);`)\n const account=()=>db.prepare('SELECT * FROM account WHERE id=1').get()\n let attempts=[],busy=false\n async function handle(req,path,user,hasStore,token){\n  check(req.method==='POST','需要 POST',405)\n  if(path==='/api/account/logout'){\n   if(token)db.prepare('DELETE FROM sessions WHERE hash=?').run(sha(token))\n   return {ok:true}\n  }\n  const enroll=path==='/api/account/enable'\n  check(enroll||path==='/api/account/login','未找到',404)\n  if(enroll)check(user?.role==='sender','请在主收银机开通',403)\n  check(hasStore,'尚未完成首次备份',503)\n  const saved=account()\n  check(saved||enroll,'请在主收银机开通',428)\n  const parts=[]\n  let size=0\n  for await(const part of req){size+=part.length;check(size<=2048,'请求过大',413);parts.push(part)}\n  let data\n  try{data=JSON.parse(Buffer.concat(parts).toString())}catch{check(false,'格式错误')}\n  const {password,aliases,id}=data||{}\n  check(typeof password==='string'&&password.length>=8&&password.length<=128,'请核对密码')\n  if(enroll)check(Array.isArray(aliases)&&aliases.length>=1&&aliases.length<=2&&aliases.every(validId),'无效账号')\n  else check(validId(id),'无效账号')\n  const now=Date.now()\n  attempts=attempts.filter(t=>t>now-60000)\n  check(!busy&&(enroll||attempts.length<10),'稍后再试',429)\n  busy=true\n  try{\n   const salt=saved?.salt||randomBytes(16)\n   const key=await derive(password,salt,32,{N:131072,r:8,p:1,maxmem:192*1024*1024})\n   if(enroll){\n    if(saved)check(timingSafeEqual(saved.verifier,key)&&saved.aliases===JSON.stringify(aliases.sort()),'门店已绑定其他账号',409)\n    else db.prepare('INSERT INTO account VALUES(1,?,?,?)').run(JSON.stringify(aliases.sort()),salt,key)\n    return {enabled:true}\n   }\n   if(!timingSafeEqual(saved.verifier,key)||!JSON.parse(saved.aliases).includes(id)){\n    attempts.push(now);check(false,'账号或密码不匹配',401)\n   }\n   const session=randomBytes(32).toString('base64url')\n   db.prepare('DELETE FROM sessions WHERE expires<=?').run(now)\n   db.prepare('INSERT INTO sessions VALUES(?,?)').run(sha(session),now+90*86400000)\n   db.exec('DELETE FROM sessions WHERE rowid NOT IN (SELECT rowid FROM sessions ORDER BY rowid DESC LIMIT 16)')\n   return {session}\n  }finally{busy=false}\n }\n return {handle,resolve(token){\n  if(validId(token)&&db.prepare('SELECT 1 FROM sessions WHERE hash=? AND expires>?').get(sha(token),Date.now()))\n   return {role:'owner',name:'老板'}\n }}\n}\n"}
const dry=process.argv[2]==='--check'
const base=join(homedir(),'.xiangtan'),target=join(base,'mirror-server')
const file=join(target,'server.js'),moduleFile=join(target,'store-account.js')
const current=read(dry?process.argv[3]:file)
const hash=text=>createHash('sha256').update(text).digest('hex')
const match=text=>hash(text)===payload.before
const clean=join(target,'server.js.before-accesslog')
const prior=match(current)?current:!dry&&current.includes('access.log')&&existsSync(clean)?read(clean):current
if(hash(current)===payload.after&&!dry){
 assert(read(moduleFile)===payload.module)
 assert(await healthy(),'服务未运行，请检查 Mac 服务')
 console.log('统一账号已启用');process.exit(0)
}
assert(match(prior),'服务版本不同，未改动。请核对菜品同步版 server.js 与诊断备份。')
let next=prior
for(const [before,after] of payload.patch){
 assert.equal(next.split(before).length,2)
 next=next.replace(before,()=>after)
}
assert.equal(hash(next),payload.after)
if(dry){console.log('升级结果与测试版本一致');process.exit(0)}
assert(process.platform==='darwin'&&JSON.parse(read(join(base,'mirror','config.json'))).mode==='mirror')
assert(!existsSync(moduleFile)||read(moduleFile)===payload.module,'已有不同版本，停止升级')
process.umask(0o077)
const launch=()=>execFileSync('/bin/launchctl',['kickstart','-k','gui/'+process.getuid()+'/com.xiangtan.mirror'])
async function healthy(){
 for(let i=0;i<18;i++){
  await new Promise(r=>setTimeout(r,750))
  const probe=async path=>fetch('http://127.0.0.1:4178/api/'+path,{signal:AbortSignal.timeout(1500)}).catch(()=>null)
  const r=await probe('account/login')
  if(r?.status===405&&r.headers.get('x-store-account')==='1'&&(await probe('menu'))?.status===401)return true
 }
 return false
}
const backup=file+'.before-account-'+Date.now(),tmp=backup+'.mjs'
if(!existsSync(moduleFile))writeFileSync(moduleFile,payload.module,{flag:'wx'})
writeFileSync(tmp,next,{flag:'wx'})
for(const f of [moduleFile,tmp])execFileSync(process.execPath,['--check',f])
copyFileSync(file,backup)
renameSync(tmp,file)
try{launch();assert(await healthy());console.log('统一账号已启用，原账本及设备配置保留')}
catch{copyFileSync(backup,file);launch();throw Error('检查未通过，已恢复原服务')}
