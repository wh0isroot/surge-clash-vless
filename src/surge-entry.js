/* Surge entry point: deliberately no scheduled/automatic triggers. */
(function(root){
 "use strict";
 const title="Clash VLESS";
 const stop=(code)=>{throw new Error(code);};
 const api=(method,path,body)=>new Promise((resolve,reject)=>{
   try{$httpAPI(method,path,body,r=>r&&typeof r==="object"&&!r.error?resolve(r):reject(new Error("profile-api-error")));}
   catch{reject(new Error("profile-api-error"));}
 });
 async function read(name) {
   const raw=await api("GET","/v1/profiles/sections",{});
   const sections=Array.isArray(raw)?raw:raw.sections;
   // Require explicit editability, exact identified section, backing file and CAS revision.
   const matches=Array.isArray(sections)?sections.filter(s=>s&&(s.name===name||s.section===name)):
     sections&&typeof sections==="object"&&Object.prototype.hasOwnProperty.call(sections,name)?[sections[name]]:[];
   const meta=matches.length===1?matches[0]:null;
   if(!meta||meta.exists===false||(meta.name!==undefined&&meta.name!==name)||
      (meta.section!==undefined&&meta.section!==name)||
      meta.editable!==true||typeof meta.file!=="string"||!meta.file||
      typeof meta.revision!=="string"||!meta.revision)stop("read-only-or-unsupported-profile");
   const section=await api("GET","/v1/profiles/section",{name});
   if(typeof section.content!=="string"||section.revision!==meta.revision||
      (section.file!==undefined&&section.file!==meta.file))stop("profile-changed");
   return {content:section.content,revision:section.revision,file:meta.file,editable:true};
 }
 async function write(name,content,revision,file) {
   const cur=await read(name);
   if(cur.revision!==revision||cur.file!==file)stop("profile-changed");
   // Final revision is checked by the native API. Never omit it.
   const result=await api("POST","/v1/profiles/section",{name,content,revision});
   if(typeof result.revision!=="string"||!result.revision||
      (result.file!==undefined&&result.file!==file))stop("profile-write-unconfirmed");
 }
 function fetchYaml(url){
   return new Promise((resolve,reject)=>{
     try{$httpClient.get({url,timeout:20,"auto-redirect":false,"auto-cookie":false,insecure:false,
       headers:{Accept:"application/yaml, text/yaml, text/plain, application/octet-stream","User-Agent":"Clash"}},
       (e,r,d)=>{if(e||!r||r.status!==200||typeof d!=="string")reject(new Error("subscription-fetch-failed"));else resolve(d);});}
     catch{reject(new Error("subscription-fetch-failed"));}
   });
 }
 function panel(style,content){$done({title,style,content});}
 async function run(){
   if(!["button","intent","editor"].includes(typeof $trigger==="string"?$trigger:"")){
     panel("info","点击刷新手动同步；不会自动下载或修改配置。");return;
   }
   try{
     const result=await root.ClashVless.sync(typeof $argument==="string"?$argument:"|Clash VLESS",{read,write,fetch:fetchYaml},root.jsyaml);
     if(result.status==="not-configured"){panel("info","请先在模块参数填写 HTTPS 订阅 URL；留空或 unset 不执行。");return;}
     const details="已转换 "+result.count+"；非 VLESS "+result.ignored+"；重复 "+result.duplicates+"；不兼容 "+result.rejected;
     if(result.status==="partial-group-not-created"){panel("alert","节点已写入，策略组创建未确认。请确认当前配置可编辑后手动再刷新。"+details);return;}
     const reasons=Object.entries(result.errors).map(([k,v])=>k+": "+v).join("；");
     panel(result.rejected?"alert":"good",details+(reasons?"\n"+reasons:""));
   } catch(e){
     // Never surface exception text, response body, profile content, URL or credentials.
     const safe={
       "invalid-yaml":"订阅不是有效 YAML，原配置保留。",
       "invalid-proxies":"需要含有 proxies 列表的 Clash YAML，原配置保留。",
       "no-supported-vless":"没有兼容的 VLESS 节点，原配置保留。",
       "subscription-fetch-failed":"订阅下载失败；仅接受 HTTPS 200，不自动跟随跳转。",
       "read-only-or-unsupported-profile":"当前配置或两个目标分段不可编辑/不支持版本；托管配置不会修改。",
       "policy-name-collision":"节点名称与其他配置冲突，未覆盖。",
       "group-name-collision":"策略组名称已被不同定义使用，未覆盖。",
       "profile-changed":"检测到配置同时发生变更，请检查后手动刷新。",
       "profile-changed-after-write":"写入后的配置与预期不同，请检查当前配置后再刷新。",
       "invalid-url":"需要有效 HTTPS 订阅 URL（不含用户名密码、引号、逗号或片段）。",
       "invalid-group":"策略组名需为 1–48 位英文、数字、空格、下划线或连字符，不能使用保留名称。",
       "profile-api-error":"Surge 配置 API 未确认操作，请检查该配置是否可编辑并手动再试。",
       "profile-write-unconfirmed":"Surge 未确认写入结果，请检查当前配置后再刷新。"
     };
     panel("error",safe[e.message]||"同步停止。未确认的配置变更请在 Surge 内检查后再试。");
   }
 }
 run();
})(typeof globalThis!=="undefined"?globalThis:this);
