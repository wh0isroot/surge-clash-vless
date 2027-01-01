const assert=require("node:assert/strict"), vm=require("node:vm"), test=require("node:test");
const SOURCE=require("node:fs").readFileSync(require("node:path").join(__dirname,"../surge-clash-vless.js"),"utf8");
const MODULE=require("node:fs").readFileSync(require("node:path").join(__dirname,"../surge-clash-vless.sgmodule"),"utf8");
const UUID="00000000-0000-4000-8000-000000000001";
const URL="https://subscription.example.invalid/list?token=synthetic-fixture";
const group="Clash VLESS", specPrefix="CVLESS-636c61736820766c657373-";
const proxyInitial="# unrelated comment\r\nExisting = http, proxy.example.invalid, 80\r\n";
const groupInitial="# existing group\r\nExisting Group = select, Existing\r\n";
const baseNode={name:"Test node",type:"vless",server:"node.example.invalid",port:443,uuid:UUID,tls:true,udp:true};
const document=nodes=>JSON.stringify({proxies:nodes});
const Yaml="proxies:\n  - name: Test node\n    type: vless\n    server: node.example.invalid\n    port: 443\n    uuid: "+UUID+"\n    tls: true\n    udp: true\n";
function harness({input=URL+"|"+group,trigger="button",body=Yaml,proxy=proxyInitial,groups=groupInitial,editable=true,failGroup=false,failProxy=false,mutateGroup=false,redirect=false,metadata='actual'}={}){
 const state={"Proxy":{content:proxy,revision:"p1",file:"sample.conf",editable},"Proxy Group":{content:groups,revision:"g1",file:"sample.conf",editable}};
 const calls=[],logs=[];let fetches=0,writes=0,finished;
 const promise=new Promise(r=>{finished=r});
 const context={console:{log:(...a)=>logs.push(a),warn:(...a)=>logs.push(a),error:(...a)=>logs.push(a)},$argument:input,$trigger:trigger,
   $done:finished,$httpAPI:(method,path,data,cb)=>{
     calls.push({method,path,name:data.name});
     if(path==="/v1/profiles/sections"){
       const rows=Object.entries(state).map(([name,s])=>({section:name,exists:true,file:s.file,lines:s.content.split(/\r?\n/).length,editable:s.editable,revision:s.revision}));
       if(metadata==="name")for(const row of rows){row.name=row.section;delete row.section;delete row.exists;}
       if(metadata==="conflict")rows[0].name="Conflicting";
       if(metadata==="missing")rows[0].exists=false;
       cb({path:"sample.conf",profile:"Synthetic profile",sections:rows});
     }
     else if(path==="/v1/profiles/section"&&method==="GET")cb({...state[data.name]});
     else if(path==="/v1/profiles/section"&&method==="POST"){
       if(failProxy&&data.name==="Proxy"||failGroup&&data.name==="Proxy Group"||data.revision!==state[data.name].revision){cb({error:"private fixture data"});return;}
       writes++;state[data.name].content=data.content;state[data.name].revision+="x";
       cb({...state[data.name],changed:true});
     }else cb({error:"unexpected path"});
   },
   $httpClient:{get:(o,cb)=>{fetches++;assert.equal(o.url,URL);assert.equal(o["auto-redirect"],false);assert.equal(o["auto-cookie"],false);assert.equal(o.insecure,false);
       if(mutateGroup)state["Proxy Group"].revision+="changed";
       cb(null,{status:redirect?302:200},body);}}
 };
 vm.createContext(context); vm.runInContext(SOURCE,context,{timeout:3000});
 return {context,state,calls,logs,promise,get fetches(){return fetches},get writes(){return writes}};
}
function api(){const h=harness({trigger:"auto-interval"});return {a:h.context.ClashVless,y:h.context.jsyaml};}
test("real YAML block + flow syntax, only VLESS, stable duplicate handling",()=>{
 const {a,y}=api(), sp=a.groupSpec(group);
 const mixed=Yaml+"  - {name: Other, type: ss, server: ignored.example.invalid}\n  - {name: Test node, type: vless, server: second.example.invalid, port: 443, uuid: "+UUID+", tls: true}\n  - {name: Test node, type: vless, server: node.example.invalid, port: 443, uuid: "+UUID+", tls: true, udp: true}\n";
 const r=a.convert(mixed,sp,y);
 assert.equal(r.lines.length,2);assert.equal(r.ignored,1);assert.equal(r.duplicates,1);
 assert.ok(r.lines.every(x=>x.startsWith(specPrefix)&&x.includes(" = vless,")));
 assert.equal(r.lines.join("\n"),a.convert(document([baseNode,{...baseNode,server:"second.example.invalid"}]),sp,y).lines.join("\n"));
});
test("RAW TLS Vision, REALITY, ws, HTTPUpgrade, grpc, XHTTP mappings",()=>{
 const {a}=api(), n=x=>a.convertNode({...baseNode,...x}).descriptor;
 assert.match(n({flow:"xtls-rprx-vision",servername:"sni.example.invalid"}),/tls=true, sni=sni.example.invalid, flow=xtls-rprx-vision/);
 const real=n({servername:"sni.example.invalid","reality-opts":{"public-key":"A".repeat(43),"short-id":"01"}, "client-fingerprint":"chrome",flow:"xtls-rprx-vision"});
 assert.match(real,/reality-public-key=A+/,);assert.match(real,/reality-short-id=01/);assert.match(real,/client-fingerprint=chromium-155/);assert.doesNotMatch(real,/tls=true/);
 assert.match(n({network:"ws","ws-opts":{path:"/socket",headers:{Host:"web.example.invalid"}}}),/ws=true, ws-path=\/socket, ws-headers=Host:web.example.invalid/);
 assert.match(n({network:"httpupgrade","http-upgrade-opts":{path:"/up"}}),/ws-http-upgrade=true/);
 assert.match(n({network:"grpc","grpc-opts":{"grpc-service-name":"test","grpc-mode":"multi"}}),/grpc=true, grpc-service-name=test, grpc-mode=multi/);
 assert.match(n({network:"xhttp","xhttp-opts":{host:"cdn.example.invalid",path:"/test",mode:"packet-up"}}),/xhttp=true, xhttp-path=\/test, xhttp-host=cdn.example.invalid, xhttp-mode=packet-up/);
 assert.match(n({alpn:["h2","http/1.1"]}),/alpn="h2,http\/1.1"/);
});
test("reject unsafe downgrade, unsupported transport/security and injection",()=>{
 const {a,y}=api(), sp=a.groupSpec(group);
 for(const changes of [{"skip-cert-verify":true},{network:"kcp"},{network:"grpc",tls:false},{network:"ws",flow:"xtls-rprx-vision"},{name:"bad\n[Rule]"},{server:"node.example.invalid, tls=false"},{network:"ws","ws-opts":{path:"/bad, tls=false"}},{"reality-opts":{"public-key":"invalid"}},{udp:false},{encryption:"unsupported"},{network:"ws","ws-opts":{"max-early-data":1}},{network:"xhttp","xhttp-opts":{extra:{}}},{"client-fingerprint":"random"},{sni:"off"}]){
   assert.throws(()=>a.convert(document([{...baseNode,...changes}]),sp,y),/no-supported-vless/);
 }
 assert.throws(()=>a.convert("proxies: [\n",sp,y),/invalid-yaml/);
 assert.throws(()=>a.convert("proxies: []\nproxies: []",sp,y),/invalid-yaml/);
 assert.throws(()=>a.parseArgs("http://subscription.example.invalid/list|"+group),/invalid-url/);
 assert.throws(()=>a.parseArgs("https://user@subscription.example.invalid/list|"+group),/invalid-url/);
});
test("actual bundled entrypoint initializes two sections with CAS and no secrets in panel",async()=>{
 const h=harness();const r=await h.promise;
 assert.equal(r.style,"good");assert.equal(h.fetches,1);assert.equal(h.writes,2);
 assert.ok(h.state.Proxy.content.startsWith(proxyInitial));
 assert.ok(h.state["Proxy Group"].content.startsWith(groupInitial));
 assert.match(h.state["Proxy Group"].content,/Clash VLESS = select, include-all-proxies=true, policy-regex-filter=\^CVLESS-/);
 assert.doesNotMatch(h.state["Proxy Group"].content,/DIRECT/);
 assert.doesNotMatch(JSON.stringify(r),/example\.invalid|00000000|synthetic-fixture/);
 assert.equal(h.logs.length,0);
 const h2=harness({proxy:h.state.Proxy.content,groups:h.state["Proxy Group"].content});
 assert.equal((await h2.promise).style,"good");assert.equal(h2.writes,0);
 const h3=harness({proxy:h.state.Proxy.content,groups:h.state["Proxy Group"].content,body:document([{...baseNode,server:"replacement.example.invalid"}])});
 assert.equal((await h3.promise).style,"good");assert.equal(h3.writes,1);assert.equal(h3.state["Proxy Group"].content,h.state["Proxy Group"].content);
 assert.match(h3.state.Proxy.content,/replacement\.example\.invalid/);assert.doesNotMatch(h3.state.Proxy.content,/node\.example\.invalid/);
});
test("blank, automatic, read-only, collision, malformed subscription all no writes",async()=>{
 for(const config of [{input:"|"+group},{input:"unset|"+group},{trigger:"auto-interval"},{trigger:"http-api"},{editable:false},{groups:groupInitial+group+" = select, Existing"},{proxy:proxyInitial+specPrefix+"foreign = http, x.example.invalid, 80"},{body:"proxies: [\n"},{body:"proxies: []"},{redirect:true},{mutateGroup:true},{failProxy:true}]){
   const h=harness(config),r=await h.promise;
   assert.equal(h.writes,0);assert.doesNotMatch(JSON.stringify(r),/private fixture data|example\.invalid|synthetic-fixture/);
 }
});
test("group CAS failure leaves exact own nodes and unrelated groups unchanged; retry completes",async()=>{
 const h=harness({failGroup:true});const r=await h.promise;
 assert.equal(r.style,"alert");assert.equal(h.writes,1);assert.equal(h.state["Proxy Group"].content,groupInitial);
 assert.match(h.state.Proxy.content,/BEGIN clash-vless/);assert.ok(h.state.Proxy.content.startsWith(proxyInitial));
 const resume=harness({proxy:h.state.Proxy.content,groups:groupInitial});
 assert.equal((await resume.promise).style,"good");assert.equal(resume.writes,1);
 assert.match(resume.state["Proxy Group"].content,/Clash VLESS = select/);
});
test("conditional policy name collision is not ignored as comment", async()=>{
 const h=harness({proxy:proxyInitial+"#!REQUIREMENT CORE_VERSION>=6013000 "+specPrefix+"foreign = http, x.example.invalid, 80"});
 assert.equal((await h.promise).style,"error");assert.equal(h.writes,0);assert.equal(h.fetches,0);
});

test("actual Surge 6.13 section metadata, documented name alias and identity conflict",async()=>{
 for(const metadata of ["actual","name"]){
   const h=harness({metadata}); assert.equal((await h.promise).style,"good"); assert.equal(h.writes,2);
 }
 for(const metadata of ["conflict","missing"]){
   const h=harness({metadata}); assert.equal((await h.promise).style,"error"); assert.equal(h.writes,0); assert.equal(h.fetches,0);
 }
});

test("module header has valid non-empty defaults and unset is inert",async()=>{
 const header=MODULE.split(/\r?\n/).find(l=>l.startsWith("#!arguments="));
 assert.ok(header);
 const fields=header.slice("#!arguments=".length).split(",");
 assert.deepEqual(fields,["url:unset","group:Clash VLESS"]);
 assert.ok(fields.every(f=>/^[A-Za-z0-9_]+:[^,\r\n]+$/.test(f)));
 assert.match(MODULE, /^#!version=1\.0\.1$/m);
 assert.match(MODULE, /\/v1\.0\.1\/surge-clash-vless\.js/);
 const h=harness({input:"unset|"+group});
 assert.equal((await h.promise).style,"info");assert.equal(h.fetches,0);assert.equal(h.writes,0);assert.equal(h.calls.length,0);
 const blank=harness({input:"|"+group});
 assert.equal((await blank.promise).style,"info");assert.equal(blank.fetches,0);assert.equal(blank.writes,0);assert.equal(blank.calls.length,0);
});
