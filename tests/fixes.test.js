const test=require("node:test"),assert=require("assert"),vm=require("vm"),fs=require("fs");
const html=fs.readFileSync(__dirname+"/../index.html","utf8").replace(/\r/g,"");
const fn=n=>{const i=html.search(new RegExp("(async )?function "+n+"\\("));return html.slice(i,html.indexOf("\n}\n",i)+3);};
test("inline scripts parse",()=>{for(const m of html.matchAll(/<script(?![^>]*\bsrc=)([^>]*)>([\s\S]*?)<\/script>/g))if(!/json|module/.test(m[1]))new vm.Script(m[2]);});
test("empty Russian result that finishes before English still leaves the spinner",async()=>{
 const shown=[],WP={tok:1,lang:"ru",loaded:{},eps:null};
 const c={WP,wpSyncSelects(){},wpAvailProviders:()=>[],wpUseLang:l=>shown.push(l),
  wpFetchSubset:(t,i,l)=>new Promise(r=>setTimeout(r,l==="ru"?1:20))};
 vm.runInNewContext(fn("wpLoadLangSubsets")+'wpLoadLangSubsets(1,1,"ru");wpLoadLangSubsets(1,1,"en")',c);
 await new Promise(r=>setTimeout(r,60));assert.ok(shown.includes("ru"));
});
test("hung catalog request times out",async()=>{
 const WP={tok:1,langErr:{}},c={WP,WP_CAT_TIMEOUT:10,WP_CAT_INFLIGHT:new Map(),exStore:{get:()=>null},wpCatGet:()=>null,
  db:{functions:{invoke:()=>new Promise(()=>{})}},setTimeout,clearTimeout,console:{warn(){}}};
 vm.runInNewContext(fn("wpFetchSubset")+'this.p=wpFetchSubset(1,1,"ru","yani")',c);
 assert.equal((await c.p).length,0);assert.equal(WP.langErr.ru,true);
});
const ts=fs.readFileSync(__dirname+"/../supabase/functions/get-players/index.ts","utf8").replace(/\r/g,"");
const cut=n=>{const i=ts.search(new RegExp("(export )?function "+n));return ts.slice(i,ts.indexOf("\n}\n",i)+3).replace("export ","");};
const strip=require("module").stripTypeScriptTypes;
test("withDeadline and vidlink URL",async()=>{
 const c={setTimeout,clearTimeout,console:{warn(){}}};
 vm.runInNewContext(strip(cut("withDeadline")+cut("fetchVidlinkStreams")),c);
 assert.equal(await c.withDeadline(new Promise(()=>{}),5,"late"),"late");
 assert.equal(await c.withDeadline(Promise.reject(1),50,"err"),"err");
 assert.match(c.fetchVidlinkStreams("vidlink:5114:2:dub").streams[0].url,/^https:\/\/vidlink\.pro\/anime\/5114\/2\/dub\?/);
});
test("YummyAnime Kodik embeds are picked out",()=>{
 const c={isAllowedKodikEmbed:u=>/kodik/.test(u)};
 vm.runInNewContext(strip(cut("yaniKodikKey")+cut("yaniKodikVideos")),c);
 const r=c.yaniKodikVideos([{number:"1",iframe_url:"//kodik.info/seria/1",data:{player:"Плеер Kodik",dubbing:"AniStar"}},{number:"1",iframe_url:"https://player.aksor.tv/x",data:{player:"Aksor"}}]);
 assert.equal(r.length,1);assert.equal(r[0].url,"https://kodik.info/seria/1");
});
