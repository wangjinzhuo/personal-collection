(() => {
"use strict";
const $ = (id) => document.getElementById(id);
const cats = {
 all:{label:"全部收藏",short:"全部",icon:"◈",en:"COLLECTION"},
 book:{label:"图书馆",short:"图书",icon:"▤",en:"BOOK"},
 movie:{label:"影视馆",short:"影视",icon:"▥",en:"FILM"},
 music:{label:"音乐馆",short:"音乐",icon:"◉",en:"MUSIC"},
 stage:{label:"舞台剧馆",short:"舞台剧",icon:"◇",en:"STAGE"},
 game:{label:"游戏馆",short:"游戏",icon:"⌘",en:"GAME"}
};
const catOrder=["book","movie","music","stage","game"];
const statusMap={book:{collect:"读过",do:"在读",wish:"想读"},movie:{collect:"看过",do:"在看",wish:"想看"},music:{collect:"听过",do:"在听",wish:"想听"},stage:{collect:"看过",do:"在看",wish:"想看"},game:{collect:"玩过",do:"在玩",wish:"想玩"}};
const STORE="jinzhuo-personal-collection:v1:encrypted-vault";
const PAGE=48, encoder=new TextEncoder(), decoder=new TextDecoder();
let state=null, currentCategory="all", page=1, view="grid", filterCache=new WeakMap(), selected=null, editing=null, fileVault=null, toastTimer=null, localVaultCache=null, saving=false;
const fmt=n=>new Intl.NumberFormat("zh-CN").format(n);
const status=r=>statusMap[r.category]?.[r.status]||r.status;
const normalize=s=>String(s??"").normalize("NFKD").replace(/\p{Diacritic}/gu,"").toLowerCase().trim();
function el(tag,cls,text){const node=document.createElement(tag);if(cls)node.className=cls;if(text!==undefined)node.textContent=String(text);return node;}
function clear(node){node.replaceChildren();}
function today(){const d=new Date();return [d.getFullYear(),String(d.getMonth()+1).padStart(2,"0"),String(d.getDate()).padStart(2,"0")].join("-");}
function safeLink(s,cover=false){try{const u=new URL(s);if(u.protocol!=="https:")return "";if(cover&&!/^(?:[a-z0-9-]+\.)*doubanio\.com$/i.test(u.hostname))return "";return u.href;}catch{return "";}}
function b64ToBytes(s){return Uint8Array.from(atob(s),c=>c.charCodeAt(0));}
function bytesToB64(b){let t="";for(let i=0;i<b.length;i+=0x8000)t+=String.fromCharCode(...b.subarray(i,i+0x8000));return btoa(t);}
function validateEnvelope(v){
 if(!v||v.format!=="collection-v1"||v.algorithm!=="AES-256-GCM"||v.kdf!=="PBKDF2-SHA256"||!Number.isInteger(v.iterations)||v.iterations<100000||v.iterations>1500000||!["gzip","none"].includes(v.compression)||typeof v.ciphertext!=="string"||v.ciphertext.length>50000000)throw new Error("不支持的加密数据库格式");
 if(b64ToBytes(v.salt).length!==16||b64ToBytes(v.iv).length!==12)throw new Error("加密数据库格式错误");
 return v;
}
function validateData(data){
 if(!data||data.schema!==1||!Array.isArray(data.records)||data.records.length>100000)throw new Error("无法识别藏馆数据");
 const keys=new Set();
 for(const r of data.records){if(!r||!catOrder.includes(r.category)||!["collect","do","wish"].includes(r.status)||typeof r.id!=="string"||typeof r.title!=="string"||!r.title)throw new Error("藏馆记录格式错误");const k=r.category+":"+r.id;if(keys.has(k))throw new Error("藏馆数据存在重复记录");keys.add(k);}
 return data;
}
async function derive(password,v){const base=await crypto.subtle.importKey("raw",encoder.encode(password),"PBKDF2",false,["deriveKey"]);return crypto.subtle.deriveKey({name:"PBKDF2",hash:"SHA-256",salt:b64ToBytes(v.salt),iterations:v.iterations},base,{name:"AES-GCM",length:256},false,["encrypt","decrypt"]);}
async function decrypt(v,password){
 validateEnvelope(v);if(!window.crypto?.subtle)throw new Error("请在支持 Web Crypto 的 HTTPS 浏览器中打开网站");
 const key=await derive(password,v);
 let payload;
 try{payload=new Uint8Array(await crypto.subtle.decrypt({name:"AES-GCM",iv:b64ToBytes(v.iv)},key,b64ToBytes(v.ciphertext)));}catch{throw new Error("密钥不正确，或密文已损坏");}
 if(v.compression==="gzip"){if(!window.DecompressionStream)throw new Error("浏览器不支持解压缩，请使用新版 Chrome、Edge 或 Safari");payload=new Uint8Array(await new Response(new Blob([payload]).stream().pipeThrough(new DecompressionStream("gzip"))).arrayBuffer());}
 return {key,data:validateData(JSON.parse(decoder.decode(payload))),vault:v};
}
async function pack(data,key,template){
 const iv=crypto.getRandomValues(new Uint8Array(12));let bytes=encoder.encode(JSON.stringify(data)),compression="none";
 if(typeof CompressionStream!=="undefined"){bytes=new Uint8Array(await new Response(new Blob([bytes]).stream().pipeThrough(new CompressionStream("gzip"))).arrayBuffer());compression="gzip";}
 const ciphertext=await crypto.subtle.encrypt({name:"AES-GCM",iv},key,bytes);
 return {format:"collection-v1",algorithm:"AES-256-GCM",kdf:"PBKDF2-SHA256",iterations:template.iterations,salt:template.salt,iv:bytesToB64(iv),compression,ciphertext:bytesToB64(new Uint8Array(ciphertext))};
}
function refreshVaultChoice(){
 const old=$("vaultChoice").value, select=$("vaultChoice");clear(select);
 select.append(new Option("网站加密备份","remote"));
 try{localVaultCache=localStorage.getItem(STORE);if(localVaultCache)select.append(new Option("本机加密修改","local"));}catch{localVaultCache=null;}
 if(fileVault)select.append(new Option("已选加密备份文件","file"));
 select.value=fileVault?"file":localVaultCache?"local":"remote";
 if(old==="remote"&&select.querySelector('option[value="remote"]')&&!localVaultCache&&!fileVault)select.value="remote";
}
async function loadVault(source){
 if(source==="file"){if(!fileVault)throw new Error("请先选择加密文件");return fileVault;}
 if(source==="local"){if(!localVaultCache)throw new Error("本机没有加密修改");return JSON.parse(localVaultCache);}
 const response=await fetch("./vault.json",{cache:"no-store",credentials:"omit"});if(!response.ok)throw new Error("未能加载网站加密备份，请稍后重试");
 return response.json();
}
$("localVault").addEventListener("change",async e=>{
 const f=e.target.files?.[0];if(!f)return;
 try{fileVault=validateEnvelope(JSON.parse(await f.text()));refreshVaultChoice();$("vaultChoice").value="file";$("unlockError").textContent="已载入加密备份文件，请输入密钥。";}
 catch{fileVault=null;refreshVaultChoice();$("unlockError").textContent="无法识别该加密备份文件";}
});
$("togglePassword").addEventListener("click",()=>{const p=$("password");p.type=p.type==="password"?"text":"password";$("togglePassword").textContent=p.type==="password"?"显示":"隐藏";});
$("unlockForm").addEventListener("submit",async e=>{
 e.preventDefault();const button=$("unlockButton"),pass=$("password"),source=$("vaultChoice").value;button.disabled=true;button.textContent="正在本地解密…";$("unlockError").textContent="";
 try{
  const v=await loadVault(source);state=await decrypt(v,pass.value.trim());state.source=source;pass.value="";pass.type="password";$("togglePassword").textContent="显示";
  $("lockView").hidden=true;$("collectionView").hidden=false;currentCategory="all";page=1;view="grid";$("coverToggle").checked=false;filterCache=new WeakMap();reset(false);refresh();window.scrollTo(0,0);
 }catch(error){$("unlockError").textContent=error.message||"解锁失败，请检查密钥与备份文件";}
 finally{button.disabled=false;button.textContent="进入藏馆";}
});
function renderNav(){
 const nav=$("categoryNav");clear(nav);
 const tally=countBy(state.data.records,"category");
 for(const k of ["all",...catOrder]){
  const button=el("button","nav-button");button.type="button";button.setAttribute("aria-current",k===currentCategory?"page":"false");
  const label=el("span","nav-label");label.append(el("span","nav-icon",cats[k].icon),el("span","",cats[k].label));
  button.append(label,el("span","nav-count",fmt(k==="all"?state.data.records.length:tally[k]||0)));button.addEventListener("click",()=>setCategory(k));nav.append(button);
 }
 $("sourceLabel").textContent=state.source==="remote"?"网站加密备份":state.source==="local"?"本机加密修改":"已打开加密备份";
}
function countBy(records,key){return records.reduce((a,r)=>{const k=r[key];a[k]=(a[k]||0)+1;return a;},Object.create(null));}
function currentRecords(){return currentCategory==="all"?state.data.records:state.data.records.filter(r=>r.category===currentCategory);}
function setCategory(k){currentCategory=k;page=1;reset(false);refresh();window.scrollTo({top:0,behavior:"smooth"});}
function renderOverview(){
 const rows=currentRecords(), full=state.data.records, count=countBy(rows,"status"), total=rows.length,tally=countBy(full,"category");
 $("pageTitle").textContent=cats[currentCategory].label;$("browseTitle").textContent=currentCategory==="all"?"浏览收藏":cats[currentCategory].label+"藏品";
 $("totalCount").textContent=fmt(total);$("overviewSubtitle").textContent=[(statusMap[currentCategory]?.collect||"已完成")+" "+fmt(count.collect||0),(statusMap[currentCategory]?.do||"进行中")+" "+fmt(count.do||0),(statusMap[currentCategory]?.wish||"计划中")+" "+fmt(count.wish||0)].join("  ·  ");
 const dist=$("distribution");clear(dist);const max=Math.max(1,...catOrder.map(k=>tally[k]||0));
 for(const k of catOrder){let n=tally[k]||0;const b=el("button","dist-item");b.type="button";b.append(el("span","",cats[k].short),el("strong","",fmt(n)));const bar=el("div","mini-bar");bar.style.width=(Math.max(n?4:0,100*n/max))+"%";b.append(bar);b.addEventListener("click",()=>setCategory(k));dist.append(b);}
 const chart=$("yearChart");clear(chart);const byYear=Object.create(null);
 for(const r of rows){const y=String(r.date||"").match(/^\d{4}/)?.[0];if(y)byYear[y]=(byYear[y]||0)+1;}
 const years=Object.keys(byYear).sort();$("chartSpan").textContent=years.length?years[0]+" — "+years.at(-1):"无日期记录";
 if(years.length){const maxY=Math.max(...Object.values(byYear));for(let y=Number(years[0]);y<=Number(years.at(-1));y++){if(y>2100||y<1900)break;const n=byYear[y]||0;const b=el("button","year-col");b.type="button";b.title=y+" 年 · "+n+" 条";b.setAttribute("aria-label",b.title);b.classList.toggle("active",$("yearFilter").value===String(y));const bar=el("span","year-bar");bar.style.height=Math.max(n?5:2,n/maxY*65)+"px";b.append(bar,el("span","year-label",String(y)));b.addEventListener("click",()=>{if([...$("yearFilter").options].some(x=>x.value===String(y))){$("yearFilter").value=String(y);page=1;renderOverview();renderResults();}});chart.append(b);}}
}
function fillFilters(){
 const y=$("yearFilter"), old=y.value;clear(y);y.append(new Option("所有年份","all"));
 const years=[...new Set(currentRecords().map(r=>String(r.date||"").match(/^\d{4}/)?.[0]).filter(Boolean))].sort().reverse();years.forEach(x=>y.append(new Option(x+" 年",x)));if(years.includes(old))y.value=old;
 const s=$("statusFilter"),oldStatus=s.value;clear(s);s.append(new Option("全部状态","all"));for(const k of ["collect","do","wish"])s.append(new Option(statusMap[currentCategory]?.[k]||({collect:"已完成",do:"进行中",wish:"计划中"})[k],k));if(["collect","do","wish"].includes(oldStatus))s.value=oldStatus;
}
function reset(shouldRender=true){$("search").value="";$("statusFilter").value="all";$("ratingFilter").value="all";$("yearFilter").value="all";$("sortFilter").value="date-desc";page=1;if(shouldRender){renderOverview();renderResults();}}
function searchable(r){
 let cached=filterCache.get(r);if(!cached){cached={title:normalize([r.title,r.fullTitle].join(" ")),all:normalize([r.title,r.fullTitle,r.metadata,r.tags,r.comment,r.date].filter(Boolean).join(" "))};filterCache.set(r,cached);}return cached;
}
function subsequence(q,t){if(q.length<3||q.length>35)return false;let i=0;for(const c of t){if(c===q[i])i++;if(i===q.length)return true;}return false;}
function getFiltered(){let rows=currentRecords(),q=normalize($("search").value),terms=q.split(/\s+/).filter(Boolean),st=$("statusFilter").value,rate=$("ratingFilter").value,yr=$("yearFilter").value,order=$("sortFilter").value;
 return rows.filter(r=>{
  if(st!=="all"&&r.status!==st)return false;if(rate==="none"&&r.rating!=null)return false;if(rate!=="all"&&rate!=="none"&&r.rating!==Number(rate))return false;if(yr!=="all"&&!String(r.date||"").startsWith(yr))return false;
  if(terms.length){const s=searchable(r);if(!terms.every(t=>s.all.includes(t)||subsequence(t,s.title)))return false;}return true;
 }).sort((a,b)=>{if(order==="title")return a.title.localeCompare(b.title,"zh-CN");if(order==="rating-desc")return (b.rating??0)-(a.rating??0)||String(b.date||"").localeCompare(String(a.date||""));if(order==="date-asc")return String(a.date||"9999").localeCompare(String(b.date||"9999"));return String(b.date||"").localeCompare(String(a.date||""));});
}
function starNode(rating){if(rating==null)return el("span","unrated","未评分");const n=Math.max(0,Math.min(5,Number(rating)||0)),s=el("span","stars");s.setAttribute("aria-label","个人评分 "+n+" 星");s.append(el("span","","★".repeat(n)),el("span","off","★".repeat(5-n)));return s;}
function compactTitle(r){return r.title.split(" / ")[0];}
function makeCover(r,detail=false){
 const box=el("div","cover "+r.category);box.append(el("span","cover-category",cats[r.category].en),el("span","cover-title",compactTitle(r)));
 if($("coverToggle").checked){const url=safeLink(r.cover,true);if(url){const img=el("img");img.alt=compactTitle(r)+" 封面";img.loading=detail?"eager":"lazy";img.referrerPolicy="no-referrer";img.addEventListener("error",()=>img.remove());img.src=url;box.append(img);}}
 const tag=el("span","status-tag "+r.status,status(r));box.append(tag);return box;
}
function makeRecord(r){
 const card=el("article","record-card");card.tabIndex=0;card.setAttribute("role","button");card.setAttribute("aria-label",r.title+"，"+status(r));const info=el("div","record-info");const name=el("h3","record-title",compactTitle(r));name.title=r.title;const meta=el("div","record-meta",r.metadata||cats[r.category].short);meta.title=r.metadata||"";const bottom=el("div","record-bottom");bottom.append(starNode(r.rating),el("span","record-date",r.date||"无日期"));info.append(name,meta,bottom);card.append(makeCover(r),info);
 card.addEventListener("click",()=>openDetail(r));card.addEventListener("keydown",e=>{if(e.key==="Enter"||e.key===" "){e.preventDefault();openDetail(r);}});return card;
}
function renderResults(){
 const rows=getFiltered();const pages=Math.max(1,Math.ceil(rows.length/PAGE));page=Math.min(Math.max(1,page),pages);
 const cards=$("cards");clear(cards);cards.className="cards "+(view==="list"?"list":"");rows.slice((page-1)*PAGE,page*PAGE).forEach(r=>cards.append(makeRecord(r)));
 $("resultCount").textContent=fmt(rows.length)+" 条结果";$("emptyState").hidden=rows.length!==0;$("pagination").hidden=rows.length===0;$("pageStatus").textContent=page+" / "+pages+" 页";$("prevPage").disabled=page===1;$("nextPage").disabled=page===pages;
 $("gridBtn").setAttribute("aria-pressed",String(view==="grid"));$("listBtn").setAttribute("aria-pressed",String(view==="list"));
}
function refresh(){if(!state)return;fillFilters();renderNav();renderOverview();renderResults();$("dataDate").textContent="数据更新： "+(state.data.updatedAt||state.data.importedAt||"未知");}
function addField(parent,label,text){if(text==null||text==="")return;parent.append(el("p","field-label",label),el("p","",text));}
function openDetail(r){
 selected=r;const body=$("detailBody");clear(body);const wrapper=el("div","detail-content"), art=el("div");art.append(makeCover(r,true));const text=el("div","detail-text");text.append(el("h3","",r.title),starNode(r.rating));addField(text,"收藏状态与日期",status(r)+(r.date?" · "+r.date:""));if(r.fullTitle&&r.fullTitle!==r.title)addField(text,"其他名称",r.fullTitle);addField(text,"作品信息",r.metadata);addField(text,"标签",r.tags);addField(text,"个人短评与笔记",r.comment);
 const url=safeLink(r.url);if(url){const link=el("a","","打开原始作品页面");link.href=url;link.target="_blank";link.rel="noopener noreferrer";text.append(link);}wrapper.append(art,text);body.append(wrapper);$("detailDialog").showModal();
}
function showToast(message){const t=$("toast");t.textContent=message;t.hidden=false;clearTimeout(toastTimer);toastTimer=setTimeout(()=>{t.hidden=true;t.textContent="";},4500);}
function openEdit(r){
 editing=r||null;if($("detailDialog").open)$("detailDialog").close();$("editHeading").textContent=r?"编辑收藏":"新增收藏";$("editTitle").value=r?.title||"";$("editCategory").value=r?.category||(currentCategory==="all"?"book":currentCategory);$("editCategory").disabled=!!r;$("editStatus").value=r?.status||"collect";$("editRating").value=r?.rating??"";$("editDate").value=/^\d{4}-\d{2}-\d{2}$/.test(r?.date||"")?r.date:today();$("editTags").value=r?.tags||"";$("editMetadata").value=r?.metadata||"";$("editUrl").value=safeLink(r?.url)||"";$("editComment").value=r?.comment||"";$("editFeedback").textContent="";$("editDialog").showModal();
}
async function saveEncrypted(){
 state.data.updatedAt=today();const v=await pack(state.data,state.key,state.vault);state.vault=v;
 try{const serialized=JSON.stringify(v);localStorage.setItem(STORE,serialized);localVaultCache=serialized;state.source="local";return true;}catch{return false;}
}
$("editForm").addEventListener("submit",async e=>{
 e.preventDefault();if(!state||saving)return;saving=true;$("saveEdit").disabled=true;
 const title=$("editTitle").value.trim();if(!title){$("editFeedback").textContent="请输入作品名称";saving=false;$("saveEdit").disabled=false;return;}
 const r={...(editing||{}),category:$("editCategory").value,id:editing?.id||"local-"+crypto.randomUUID(),title,fullTitle:editing?.title===title?(editing.fullTitle||title):title,status:$("editStatus").value,rating:$("editRating").value?Number($("editRating").value):null,date:$("editDate").value,tags:$("editTags").value.trim(),metadata:$("editMetadata").value.trim(),comment:$("editComment").value.trim(),url:safeLink($("editUrl").value),cover:editing?.cover||""};
 try{if(editing){const i=state.data.records.findIndex(x=>x.category===editing.category&&x.id===editing.id);if(i<0)throw new Error("原记录不存在");state.data.records[i]=r;}else state.data.records.push(r);filterCache=new WeakMap();const ok=await saveEncrypted();$("editDialog").close();selected=null;editing=null;refresh();showToast(ok?"已加密保存至当前浏览器。":"已更新当前会话，请立即导出加密数据库以备份。");}
 catch(error){$("editFeedback").textContent=error.message||"保存失败";}
 finally{saving=false;$("saveEdit").disabled=false;}
});
function download(data,name,type){const url=URL.createObjectURL(new Blob([data],{type}));const a=el("a");a.href=url;a.download=name;document.body.append(a);a.click();a.remove();setTimeout(()=>URL.revokeObjectURL(url),3000);}
$("settingsBtn").addEventListener("click",()=>{
 $("settingsStats").textContent=fmt(state.data.records.length)+" 条记录，更新于 "+(state.data.updatedAt||state.data.importedAt||"未知");$("sourceStats").textContent="豆瓣收藏导入于 "+(state.data.importedAt||"未知")+"。原始作品链接、个人评分、日期、标签及短评保存在加密数据库中。";$("settingsFeedback").textContent="";$("settingsDialog").showModal();
});
$("exportVault").addEventListener("click",async()=>{const button=$("exportVault");button.disabled=true;$("settingsFeedback").textContent="";try{const v=await pack(state.data,state.key,state.vault);download(JSON.stringify(v),"vault.json","application/json");$("settingsFeedback").textContent="已生成加密数据库文件。请妥善保存。";}catch{$("settingsFeedback").textContent="生成加密文件失败，请重试。";}finally{button.disabled=false;}});
function lock(){
 if(saving){showToast("正在保存，请稍后锁定。");return;}
 for(const id of ["detailDialog","editDialog","settingsDialog"])if($(id).open)$(id).close();
 for(const id of ["cards","categoryNav","distribution","yearChart","detailBody"])clear($(id));
 for(const id of ["editTitle","editTags","editMetadata","editUrl","editComment","search","settingsStats","sourceStats","overviewSubtitle","totalCount","resultCount","dataDate","pageStatus","sourceLabel","chartSpan","toast"]) {const x=$(id);if("value" in x)x.value="";else x.textContent="";}
 selected=null;editing=null;state=null;filterCache=new WeakMap();clearTimeout(toastTimer);$("toast").hidden=true;$("collectionView").hidden=true;$("lockView").hidden=false;$("unlockError").textContent="";$("password").value="";$("password").type="password";refreshVaultChoice();window.scrollTo(0,0);
}
$("lockBtn").addEventListener("click",lock);
$("closeDetail").addEventListener("click",()=>{$("detailDialog").close();selected=null;clear($("detailBody"));});$("closeDetailBottom").addEventListener("click",()=>{$("detailDialog").close();selected=null;clear($("detailBody"));});$("editBtn").addEventListener("click",()=>{if(selected)openEdit(selected);});
$("closeEdit").addEventListener("click",()=>$("editDialog").close());$("cancelEdit").addEventListener("click",()=>$("editDialog").close());$("closeSettings").addEventListener("click",()=>$("settingsDialog").close());$("closeSettingsBottom").addEventListener("click",()=>$("settingsDialog").close());$("addBtn").addEventListener("click",()=>openEdit(null));
$("search").addEventListener("input",()=>{page=1;renderResults();});for(const id of ["statusFilter","ratingFilter","yearFilter","sortFilter"])$(id).addEventListener("change",()=>{page=1;renderOverview();renderResults();});$("resetFilters").addEventListener("click",()=>reset());
$("gridBtn").addEventListener("click",()=>{view="grid";renderResults();});$("listBtn").addEventListener("click",()=>{view="list";renderResults();});$("coverToggle").addEventListener("change",renderResults);
function goPage(change){page+=change;renderResults();$("browseTitle").scrollIntoView({behavior:"smooth",block:"start"});}
$("prevPage").addEventListener("click",()=>goPage(-1));$("nextPage").addEventListener("click",()=>goPage(1));
for(const k of catOrder)$("editCategory").append(new Option(cats[k].label,k));refreshVaultChoice();
})();
