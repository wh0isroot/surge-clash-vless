/* Local-only Clash VLESS to Surge. The bundled parser is js-yaml 4.1.1 (MIT). */
(function (root) {
  "use strict";
  const MAX_YAML = 2 * 1024 * 1024, MAX_NODES = 5000;
  const fail = code => { throw new Error(code); };
  const own = (o,k) => Object.prototype.hasOwnProperty.call(o,k);
  const object = o => o !== null && typeof o === "object" && !Array.isArray(o);
  const checkKeys = (o, allowed) => {
    if (!object(o) || Object.keys(o).some(k => !allowed.includes(k))) fail("unsupported-field");
  };
  const bool = (v, fallback) => {
    if (v === undefined) return fallback;
    if (typeof v !== "boolean") fail("invalid-boolean");
    return v;
  };
  const field = (v, max=512) => {
    if (typeof v !== "string" || !v || v.length > max ||
        /[\s,\x00-\x1f\x7f-\x9f"\\#;]/u.test(v)) fail("invalid-field");
    return v;
  };
  const optional = (v, max) => v === undefined ? undefined : field(v,max);
  const enumValue = (v, values, fallback) => {
    if (v === undefined) return fallback;
    if (!values.includes(v)) fail("unsupported-value");
    return v;
  };
  const ipv4 = s => /^\d{1,3}(?:\.\d{1,3}){3}$/.test(s) &&
    s.split(".").every(x => Number(x)<=255 && String(Number(x))===x);
  function ipv6(s) {
    if (!/^[a-fA-F0-9:]+$/.test(s) || s.indexOf(":")<0) return false;
    const halves=s.split("::");
    if (halves.length>2) return false;
    const count=halves.map(h=>h ? h.split(":") : []);
    return count.every(a=>a.every(x=>/^[a-fA-F0-9]{1,4}$/.test(x))) &&
      (halves.length===2 ? count[0].length+count[1].length<8 : count[0].length===8);
  }
  function host(v) {
    const s=field(v,253);
    const ip=s.startsWith("[")&&s.endsWith("]")?s.slice(1,-1):s;
    if (ipv6(ip)) return ip;
    if (/^[\d.]+$/.test(s)) { if (ipv4(s)) return s; fail("invalid-host"); }
    if (!s.split(".").every(x=>/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$/.test(x))) fail("invalid-host");
    return s;
  }
  function path(v) { const p=field(v,1024); if (!p.startsWith("/")) fail("invalid-path"); return p; }
  function publicKey(v) {
    const s=field(v,64);
    if (!/^[A-Za-z0-9+/_-]{43}=?$/.test(s)) fail("invalid-reality-key");
    return s;
  }
  function safeName(v) {
    if (typeof v!=="string" || !v.trim() || v.length>100 ||
        /[\x00-\x1f\x7f-\x9f,=\[\]#;"\\\u2028\u2029\u202a-\u202e\u2066-\u2069]/u.test(v) || v.includes("//")) fail("invalid-name");
    return v.trim();
  }
  function groupSpec(group) {
    if (typeof group!=="string" || !/^[A-Za-z][A-Za-z0-9 _-]{0,47}$/.test(group) || group!==group.trim() ||
        (/^(?:DIRECT|REJECT(?:-DROP|-TINYGIF|-NO-DROP)?|PROXY|DEFAULT)$/i.test(group)||/^CVLESS-/i.test(group))) fail("invalid-group");
    const id=Array.from(group.toLowerCase()).map(c=>c.charCodeAt(0).toString(16).padStart(2,"0")).join("");
    const prefix="CVLESS-"+id+"-";
    return {group,prefix,begin:"# BEGIN clash-vless "+id,end:"# END clash-vless "+id,
      line:group+" = select, include-all-proxies=true, policy-regex-filter=^"+prefix};
  }
  function headers(v) {
    if (!object(v)) fail("invalid-headers");
    const names=Object.keys(v).sort((a,b)=>a.toLowerCase().localeCompare(b.toLowerCase()));
    const seen=new Set();
    return names.map(k=>{
      const low=k.toLowerCase();
      if (!/^[A-Za-z0-9-]{1,64}$/.test(k)||seen.has(low)||/^(connection|upgrade|content-length|transfer-encoding|sec-websocket-)/.test(low)) fail("unsupported-header");
      seen.add(low);
      const val=field(v[k],1024);
      if (val.includes("|")) fail("invalid-header");
      if (low==="host") host(val);
      return k+":"+val;
    }).join("|");
  }
  function convertNode(n) {
    checkKeys(n,["name","type","server","port","uuid","network","tls","servername","sni",
      "flow","reality-opts","client-fingerprint","skip-cert-verify","alpn","udp","packet-encoding",
      "ws-opts","grpc-opts","http-upgrade-opts","xhttp-opts","encryption","tfo"]);
    const name=safeName(n.name), server=host(n.server);
    const port=typeof n.port==="string" && /^\d{1,5}$/.test(n.port)?Number(n.port):n.port;
    if (!Number.isInteger(port)||port<1||port>65535) fail("invalid-port");
    const uuid=field(n.uuid,36);
    if (!/^[a-fA-F0-9]{8}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{4}-[a-fA-F0-9]{12}$/.test(uuid)) fail("invalid-uuid");
    const net=enumValue(n.network,["tcp","raw","ws","grpc","httpupgrade","xhttp","splithttp"],"tcp");
    const raw=net==="tcp"||net==="raw", ws=net==="ws", upgrade=net==="httpupgrade", grpc=net==="grpc", xhttp=net==="xhttp"||net==="splithttp";
    const real=n["reality-opts"]!==undefined;
    const tls=bool(n.tls,real);
    if (real && !tls) fail("reality-without-tls");
    if (real&&(ws||upgrade)) fail("unsupported-reality-transport");
    if (grpc&&!tls) fail("grpc-requires-tls");
    if (bool(n["skip-cert-verify"],false)) fail("insecure-certificate");
    if (n.udp!==undefined&&!bool(n.udp,true)) fail("udp-false-not-supported");
    enumValue(n["packet-encoding"],["","xudp"],"xudp");
    const flow=enumValue(n.flow,["","xtls-rprx-vision","xtls-rprx-vision-udp443"],"");
    enumValue(n.encryption,["","none"],"none"); // fail closed on unverified PQ encryption formats
    if (flow&&(!raw||!tls)) fail("unsupported-vision-combination");
    const options=["username="+uuid.toLowerCase()];
    if (tls&&!real) options.push("tls=true");
    if (n.servername!==undefined&&n.sni!==undefined&&n.servername!==n.sni) fail("conflicting-sni");
    const sni=n.servername===undefined?n.sni:n.servername;
    if (sni!==undefined) {
      if (!tls || sni==="off") fail("invalid-sni");
      options.push("sni="+host(sni));
    }
    if (real) {
      const r=n["reality-opts"];
      checkKeys(r,["public-key","short-id"]);
      if (!sni) fail("reality-requires-sni");
      options.push("reality-public-key="+publicKey(r["public-key"]));
      if (r["short-id"]!==undefined) {
        if (typeof r["short-id"]!=="string"||!/^(?:[0-9a-fA-F]{2}){0,8}$/.test(r["short-id"])) fail("invalid-reality-short-id");
        if (r["short-id"]) options.push("reality-short-id="+r["short-id"]);
      }
    }
    if (flow) options.push("flow="+flow);
    if (n["client-fingerprint"]!==undefined) {
      if (!tls) fail("fingerprint-without-tls");
      const fp=enumValue(n["client-fingerprint"],["auto","apple-26","chromium-155","none","chrome","safari"],"auto");
      options.push("client-fingerprint="+({chrome:"chromium-155",safari:"apple-26"}[fp]||fp));
    }
    if (n.alpn!==undefined) {
      if (!tls||!Array.isArray(n.alpn)||n.alpn.length===0||n.alpn.length>3||
          n.alpn.some(v=>!["h2","http/1.1","h3"].includes(v))||new Set(n.alpn).size!==n.alpn.length) fail("unsupported-alpn");
      if (real&&n.alpn.includes("h3")) fail("invalid-reality-alpn");
      options.push('alpn="'+n.alpn.join(",")+'"');
    }
    if (n.tfo!==undefined) options.push("tfo="+bool(n.tfo,false));
    const bindings=[["ws-opts",ws],["http-upgrade-opts",upgrade],["grpc-opts",grpc],["xhttp-opts",xhttp]];
    if (bindings.some(([k,enabled])=>!enabled&&own(n,k))) fail("transport-mismatch");
    if (ws||upgrade) {
      const o=n[ws?"ws-opts":"http-upgrade-opts"]||{};
      checkKeys(o,["path","headers","max-early-data","early-data-header-name"]);
      if (o["max-early-data"]!==undefined&&o["max-early-data"]!==0 ||
          o["early-data-header-name"]!==undefined&&o["early-data-header-name"]!=="") fail("unsupported-early-data");
      const p=o.path===undefined?"/":path(o.path);
      if (/[?&]ed=/.test(p)) fail("unsupported-early-data");
      options.push("ws=true","ws-path="+p);
      if (upgrade) options.push("ws-http-upgrade=true");
      if (o.headers!==undefined) {const h=headers(o.headers); if(h)options.push("ws-headers="+h);}
    }
    if (grpc) {
      const o=n["grpc-opts"]||{};
      checkKeys(o,["grpc-service-name","grpc-authority","grpc-mode"]);
      options.push("grpc=true");
      if (o["grpc-service-name"]!==undefined) options.push("grpc-service-name="+field(o["grpc-service-name"],512));
      if (o["grpc-authority"]!==undefined) options.push("grpc-authority="+field(o["grpc-authority"],253));
      if (o["grpc-mode"]!==undefined) options.push("grpc-mode="+enumValue(o["grpc-mode"],["gun","multi"]));
    }
    if (xhttp) {
      const o=n["xhttp-opts"]||{};
      checkKeys(o,["path","host","mode"]);
      options.push("xhttp=true");
      if (o.path!==undefined) options.push("xhttp-path="+path(o.path));
      if (o.host!==undefined) options.push("xhttp-host="+host(o.host));
      if (o.mode!==undefined) options.push("xhttp-mode="+enumValue(o.mode,["auto","packet-up","stream-up","stream-one"]));
    }
    return {name,descriptor:["vless",server,String(port),...options].join(", ")};
  }
  function stableHash(s) {
    let a=0x811c9dc5,b=0x9e3779b9;
    for(let i=0;i<s.length;i++){const c=s.charCodeAt(i);a=Math.imul(a^c,0x01000193);b=Math.imul(b^c,0x85ebca6b);}
    return (a>>>0).toString(16).padStart(8,"0")+(b>>>0).toString(16).padStart(8,"0");
  }
  function convert(yaml, spec, parser) {
    if (typeof yaml!=="string"||!yaml||yaml.length>MAX_YAML) fail("invalid-subscription-size");
    let doc;
    try { doc=parser.load(yaml,{schema:parser.JSON_SCHEMA}); } catch { fail("invalid-yaml"); }
    if(!object(doc)||!Array.isArray(doc.proxies)||doc.proxies.length>MAX_NODES) fail("invalid-proxies");
    const rows=new Map(), errors=Object.create(null); let ignored=0,duplicates=0;
    for (const n of doc.proxies) {
      if (!object(n)||n.type!=="vless"){ignored++;continue;}
      try {
        const {name,descriptor}=convertNode(n);
        const key=spec.prefix+stableHash(name+"\0"+descriptor)+"-"+name;
        if(rows.has(key)){
          if(rows.get(key)!==descriptor)fail("name-hash-collision");
          duplicates++;continue;
        }
        rows.set(key,descriptor);
      } catch(e) {
        if(e.message==="name-hash-collision")throw e;
        const code=/^[a-z-]+$/.test(e.message)?e.message:"invalid-node";
        errors[code]=(errors[code]||0)+1;
      }
    }
    if (!rows.size) fail("no-supported-vless");
    const lines=[...rows.entries()].sort((a,b)=>a[0]<b[0]?-1:a[0]>b[0]?1:0).map(([name,d])=>name+" = "+d);
    return {lines,ignored,duplicates,rejected:Object.values(errors).reduce((a,b)=>a+b,0),errors};
  }
  function parts(text) {
    if(typeof text!=="string"||text.length>8*1024*1024||/\r(?!\n)/.test(text))fail("unsupported-section");
    const eol=text.includes("\r\n")?"\r\n":"\n";
    if(eol==="\r\n"&&/(^|[^\r])\n/.test(text))fail("mixed-line-endings");
    return {lines:text.split(eol),eol};
  }
  function named(s) {
    if(/^\s*(?:#|\/\/|$)/.test(s))return null;
    const i=s.indexOf("=");
    return i<0?null:s.slice(0,i).trim();
  }
  function append(text, payload, eol) {
    return text+(text&&!text.endsWith(eol)?eol:"")+payload.join(eol)+(text.endsWith(eol)?eol:"");
  }
  function proxyPlan(text,spec,lines) {
    const p=parts(text);let start=-1,end=-1;
    for(let i=0;i<p.lines.length;i++){
      if(p.lines[i]===spec.begin){if(start!==-1||end!==-1)fail("invalid-managed-block"); start=i;}
      if(p.lines[i]===spec.end){if(start===-1||end!==-1)fail("invalid-managed-block");end=i;}
    }
    if((start===-1)!==(end===-1))fail("invalid-managed-block");
    for(let i=0;i<p.lines.length;i++){
      const name=named(p.lines[i]);
      const inside=i>start&&i<end;
      if(inside&&(!name||!name.startsWith(spec.prefix)||!/^vless,/i.test(p.lines[i].slice(p.lines[i].indexOf("=")+1).trim())))fail("invalid-managed-block");
      if(!inside&&/#!REQUIREMENT\b/.test(p.lines[i])&&(p.lines[i].toLowerCase().includes(spec.prefix.toLowerCase())||p.lines[i].toLowerCase().includes(spec.group.toLowerCase()+" =")))fail("policy-name-collision");
      if(!inside&&name&&(name.toLowerCase().startsWith(spec.prefix.toLowerCase())||name.toLowerCase()===spec.group.toLowerCase()))fail("policy-name-collision");
    }
    const block=[spec.begin,...lines,spec.end];
    return start===-1?append(text,block,p.eol):[...p.lines.slice(0,start),...block,...p.lines.slice(end+1)].join(p.eol);
  }
  function groupPlan(text,spec){
    const p=parts(text), matches=p.lines.filter(l=>named(l)?.toLowerCase()===spec.group.toLowerCase());
    if(p.lines.some(l=>named(l)?.toLowerCase().startsWith(spec.prefix.toLowerCase())))fail("policy-name-collision");
    if(p.lines.some(l=>/#!REQUIREMENT\b/.test(l)&&(l.toLowerCase().includes(spec.prefix.toLowerCase())||l.toLowerCase().includes(spec.group.toLowerCase()+" ="))))fail("group-name-collision");
    if(matches.length>1 || (matches.length===1&&matches[0].trim()!==spec.line))fail("group-name-collision");
    return matches.length?text:append(text,[spec.line],p.eol);
  }
  function parseArgs(input) {
    const i=input.indexOf("|");
    if(i<0||input.indexOf("|",i+1)!==-1)fail("invalid-arguments");
    const url=input.slice(0,i).trim(), group=input.slice(i+1).trim();
    if(!url||url==="unset")return null;
    // No credentials through another service. HTTPS only, no userinfo, no fragment, no redirects.
    if(url.length>4096||!/^(?:https:\/\/)(?:[A-Za-z0-9.-]+|\[[A-Fa-f0-9:]+\])(?::[0-9]{1,5})?(?:[/?][^\s"#|\\,<>\x00-\x1f]*)?$/i.test(url))fail("invalid-url");
    return {url,spec:groupSpec(group)};
  }
  async function sync(input,io,parser) {
    const args=parseArgs(input);
    if(!args)return {status:"not-configured"};
    const {url,spec}=args;
    const [p,g]=await Promise.all([io.read("Proxy"),io.read("Proxy Group")]);
    for(const s of [p,g])if(!s||typeof s.revision!=="string"||!s.revision||typeof s.content!=="string"||s.editable===false)fail("read-only-or-unsupported-profile");
    // No writes or network until profile preflight has passed.
    groupPlan(g.content,spec);proxyPlan(p.content,spec,[]);
    const data=convert(await io.fetch(url),spec,parser);
    const next=proxyPlan(p.content,spec,data.lines);
    const groupNext=groupPlan(g.content,spec);
    // Recheck the group before importing. A CAS protects each actual write;
    // no documented API transaction spans sections.
    const latestGroup=await io.read("Proxy Group");
    if(latestGroup.revision!==g.revision||latestGroup.content!==g.content||latestGroup.file!==g.file)fail("profile-changed");
    if(next!==p.content)await io.write("Proxy",next,p.revision,p.file);
    if(groupNext!==g.content) {
      try {await io.write("Proxy Group",groupNext,g.revision,g.file);}
      catch {return {status:"partial-group-not-created",count:data.lines.length,rejected:data.rejected,ignored:data.ignored,duplicates:data.duplicates,errors:data.errors};}
    }
    const pFinal=await io.read("Proxy"),gFinal=await io.read("Proxy Group");
    if(pFinal.content!==next||gFinal.content!==groupNext||pFinal.file!==p.file||gFinal.file!==g.file)fail("profile-changed-after-write");
    return {status:"ok",count:data.lines.length,rejected:data.rejected,ignored:data.ignored,duplicates:data.duplicates,errors:data.errors};
  }
  const api={convert,convertNode,groupSpec,proxyPlan,groupPlan,parseArgs,sync};
  if(typeof module!=="undefined"&&module.exports){module.exports=api;return;}
  root.ClashVless=api;
})(typeof globalThis!=="undefined"?globalThis:this);
