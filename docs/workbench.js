'use strict';
(() => {
 const desk=$('desk'), nav=$('desk-nav'), detail=$('case');
 const routes={live:'Live monitor',changes:'Since review',warnings:'Early warnings',sources:'Source leaderboard',campaigns:'Campaigns',inventory:'My inventory',weekly:'Weekly report'};
 const unique=xs=>[...new Set(xs)];
 const when=iso=>iso?new Date(iso).toLocaleString(undefined,{day:'numeric',month:'short',hour:'2-digit',minute:'2-digit'}):'—';
 const heading=(title,sub,...tools)=>el('div','deskHead',el('div','',el('h1','',title),el('p','quiet',sub)),el('div','deskTools',...tools));
 const box=(...nodes)=>el('section','surface',...nodes);
 const note=t=>el('p','quiet',t);
 const empty=t=>el('p','noData',t);
 const tag=(t,color='')=>el('span','pill '+color,t);
 const metric=(label,value)=>el('div','metric',el('span','',label),el('strong','',String(value)));
 const field=(label,values,value,handle)=>{
   const select=el('select','control');
   select.setAttribute('aria-label',label);
   for (const item of values) select.add(new Option(item[1],item[0]));
   select.value=value;
   select.onchange=()=>handle(select.value);
   return select;
 };
 function read(key,initial){
   try{return JSON.parse(localStorage.getItem('tim.'+key)??'null')??initial;}catch{return initial;}
 }
 function save(key,value){
   try{localStorage.setItem('tim.'+key,JSON.stringify(value));return true;}
   catch{desk.prepend(empty('Browser storage unavailable. Your changes could not be saved.'));return false;}
 }
 let since=read('since',null),inventory=read('inventory',[]),follows=read('follows',[]);
 let span='last', stage='all',order='early',sector='',actor='',active='',locationFilter='',tracked=false,search='';
 let current='live',latest=null;
 const inText=(r,q)=>String(r||'').toLowerCase().includes(q.toLowerCase());
 function filterBox(label,draw){
   const f=el('input','control');f.type='search';f.placeholder=label;f.value=search;
   f.setAttribute('aria-label',label);f.oninput=()=>{search=f.value;draw();};return f;
 }
 function rowButton(c){return button('identifier',()=>openCase(c),c);}
 function reportRow(r){
   return el('article','reportRow',el('div','identifierLine',r.cve?rowButton(r.cve):null,
    tag(r.stage||KIND[r.kind]||'Report',r.in_kev||r.added||r.kind==='kev'?'red':r.corroborated?'green':'amber')),
    el('div','story',r.title,el('small','',r.source||String(r.sources)+(r.sources===1?' reporting source':' reporting sources'))),
    el('time','quiet',when(r.time||r.latest)));
 }
 function openCase(c){
   const s=feed.signals.find(r=>r.cve===c), rs=feed.review.filter(r=>r.cve===c);
   const seen=new Set(), log=el('ol','events');
   const updates=[...(s?.reports||[]),...rs].sort((a,b)=>a.time.localeCompare(b.time));
   for(const u of updates){
     const key=[u.time,u.link,u.kind].join('|');if(seen.has(key))continue;seen.add(key);
     log.append(el('li','',el('time','quiet',when(u.time)),el('b','',KIND[u.kind]||'Report'),link(u.link,u.source)));
   }
   const packages=feed.packages[c]||[];
   detail.replaceChildren(button('control dismiss',()=>detail.close(),'Close'),el('h2','',c));
   detail.querySelector('h2').id='caseTitle';
   detail.append(tag(s?.stage||'Reported',s?.added?'red':'amber'),el('p','summary',s?.title||rs[0]?.title||'Outside the recent reporting window.'),
    s?note(String(s.sources)+' reporting sources · '+s.independent+' distinct direct reports'+(s.official?' · KEV dated '+s.official:'')):nullNode(),
    log,...packages.map(p=>el('p','subline',p.name+' · '+(p.affected||'Check advisory')+(p.fixed?' · First fixed '+p.fixed:''))),
    el('div','deskTools',link('https://nvd.nist.gov/vuln/detail/'+c,'NVD record'),link('https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext='+c,'CISA KEV')));
   if(!detail.open)detail.showModal();
 }
 const nullNode=()=>document.createTextNode('');
 detail.onclose=()=>{if(location.hash.startsWith('#cve/')) location.hash='changes';};
 function changes(){
   const end=ms(feed.generated), saved=span==='last'&&since, start=saved?ms(since):end-(span==='last'?12:Number(span))*3600000;
   const rows=feed.review.filter(r=>ms(r.time)>start);
   const list=box();
   const draw=()=>{
     const matches=rows.filter(r=>inText([r.cve,r.title,r.source].join(' '),search));
     list.replaceChildren(...matches.map(reportRow));
     if(!matches.length)list.append(empty('No matching changes in this window.'));
   };
   desk.append(heading('What changed','Last review · '+(since?when(since):'No checkpoint yet')+' · Saved in this browser',
     field('Review window',[['last',since?'Since last review':'Last 12 hours'],['8','Last 8 hours'],['24','Last 24 hours'],['168','Last 7 days']],span,v=>{span=v;renderPage();}),
     button('control primary',()=>{if(save('since',feed.generated)){since=feed.generated;span='last';renderPage();}},'Mark reviewed')),
     el('div','measures',metric('CVEs with updates',unique(rows.map(r=>r.cve)).length),metric('KEV additions',rows.filter(r=>r.kind==='kev').length),
        metric('Exploitation reports',rows.filter(r=>r.kind==='exploited').length),metric('Malware links',rows.filter(r=>r.kind==='malware').length)),
     el('div','lineup',el('h2','',saved?'New since '+when(since):'Recent changes'),filterBox('Filter changes',draw)),list,
     note('Shows the latest event per CVE and category from up to seven days of reports. A checkpoint uses the last feed update.'));
   draw();
 }
 function warnings(){
   const rows=feed.signals;
   const phases=['Early report','Corroborated','Listed in KEV','KEV unavailable'];
   const list=box();
   const draw=()=>{
     const matches=rows.filter(r=>(stage==='all'||stage===r.stage)&&inText([r.cve,r.title,...r.reports.map(x=>x.source)].join(' '),search));
     list.replaceChildren(...matches.map(reportRow));
     if(!matches.length)list.append(empty('No reports for this selection.'));
   };
   desk.append(heading('Early warnings','Exploitation claims and KEV additions observed in the past 30 days.',
      filterBox('CVE, source or product',draw)),
      el('div','phaseFilters',...[['all','All signals'],...phases.filter(v=>rows.some(r=>r.stage===v)).map(v=>[v,v])].map(([id,name])=>{
         const b=button('control'+(stage===id?' primary':''),()=>{stage=id;renderPage();},name+' · '+rows.filter(r=>id==='all'||r.stage===id).length);
         b.setAttribute('aria-pressed',String(stage===id));return b;})),
      note('Corroboration requires direct wording from two publishers with different hosts and headlines. Shared upstream reporting remains possible. Open any CVE for its timeline.'),list);
   draw();
 }
 function sources(){
   const rows=feed.reliability, leaders=rows.filter(r=>r.early);
   const list=box();
   const draw=()=>{
    const sorted=[...rows].sort((a,b)=>(b[order]??-1)-(a[order]??-1));
    const top=Math.max(1,...rows.map(x=>x.early));
    list.replaceChildren(el('div','rankRow hdr',...['Rank / publisher','Early CVEs','Median lead','Availability','Duplicates','Reviewed precision'].map(t=>el('span','',t))));
    for(const [idx,r] of sorted.entries()){
     if(!inText(r.name,search))continue;
     const meter=el('meter','');meter.min=0;meter.max=top;meter.value=r.early;meter.setAttribute('aria-label',r.early+' early CVEs');
     const labeled=(label,val)=>el('div','measure',el('small','',label),val);
     const title=el('div','rankRow',el('div','pub',el('b','quiet',idx+1),el('strong','',r.name)),
       labeled('Early CVEs',el('div','meterWrap',meter,el('b','',r.early))),
       labeled('Median lead',r.hours==null?'—':r.hours+' h'),
       labeled('Availability',r.checks?r.availability+'%':'—'),
       labeled('Duplicates',r.unique?r.duplicates+' / '+(r.unique+r.duplicates):'—'),
       labeled('Reviewed precision',r.precision?.[1]?(100*r.precision[0]/r.precision[1]).toFixed(1)+'% · '+r.precision[0]+'/'+r.precision[1]:'—'));
     const extra=el('div','expand',note(r.passed+' of '+r.checks+' observed checks succeeded · '+r.unique+' unique exploitation claims · '+r.early+' early'),
       ...r.examples.map(e=>el('div','example',rowButton(e.cve),when(e.first)+' → '+when(e.listed),e.hours+' h')));
     list.append(el('details','rankEntry',el('summary','',title),extra));
    }
    if(list.children.length===1)list.append(empty('No matching sources.'));
   };
   desk.append(heading('Source reliability','Rolling 30 days · Select a publisher to see checks and measured leads.',
     filterBox('Find a publisher',draw),field('Sort leaderboard',[['early','Most early CVEs'],['hours','Longest median lead'],['availability','Highest availability'],['unique','Most distinct reports'],['duplicates','Most duplicates']],order,v=>{order=v;draw();})),
     el('div','measures',metric('Sources monitored',rows.length),metric('Sources ahead of KEV',leaders.length),
       metric('Early source–CVE pairs',leaders.reduce((n,v)=>n+v.early,0)),metric('Checks observed',rows.reduce((n,v)=>n+v.checks,0).toLocaleString())),
     list,el('div','notes',note('Early credit requires observation before the UTC date of KEV listing. Hours compare the first report with this monitor’s first KEV observation. Timing includes polling delays.'),
      note('Duplicates count additional reports by the same publisher about the same exploitation claim. Availability starts when this feature was enabled. A dash means no sample.'),
      el('p','quiet','Reviewed precision measures classifier performance on the ',link('https://github.com/vigneshkumarkasani/threat-intel-monitor/blob/main/evaluation/PRECISION.md','archived human-reviewed sample'),'. It does not rate the truth of a publisher’s claims.')));
   draw();
 }

 function atlas(){
   const dossiers=feed.campaigns;
   const setSector=v=>{sector=v;locationFilter='';renderPage();};
   const choices=dossiers.filter(d=>(!actor||actor===d.actor)&&(!sector||d.sectors.includes(sector))&&(!tracked||follows.includes(d.actor)));
   const selected=choices.filter(d=>!locationFilter||d.locations.some(l=>l[0]===locationFilter));
   const focus=selected.find(d=>d.id===active)||selected[0];
   const svg=(type,attrs)=>{const node=document.createElementNS('http://www.w3.org/2000/svg',type);for(const key in attrs)node.setAttribute(key,attrs[key]);return node;};
   const world=svg('svg',{viewBox:'0 0 900 430',role:'group','aria-label':'Reported regions. Choose a point to filter campaigns.'});
   for(let i=0;i<900;i+=75)world.append(svg('path',{d:'M'+i+' 0v430',class:'graticule'}));
   for(let j=0;j<430;j+=75)world.append(svg('path',{d:'M0 '+j+'h900',class:'graticule'}));
   world.append(svg('path',{d:window.landShape,class:'land'}));
   const places=new Map();
   for(const d of choices)for(const [name,x,y] of d.locations)places.set(name,[x,y,(places.get(name)?.[2]||0)+1]);
   const choose=name=>{locationFilter=locationFilter===name?'':name;active='';renderPage();};
   for(const [name,[x,y,n]] of places){
     const chosen=name===locationFilter||(!locationFilter&&focus?.locations.some(l=>l[0]===name));
     const pin=svg('g',{transform:'translate('+(x+180)*2.5+' '+(90-y)*2.5+')',role:'button',tabindex:'0',
       'aria-label':name+' · '+n+' campaigns',class:chosen?'pin picked':'pin'});
     const t=svg('title',{});t.textContent=name+' · '+n;
     pin.append(t,svg('circle',{r:12+2*n,class:'halo'}),svg('circle',{r:5+n}));
     pin.onclick=()=>choose(name);
     pin.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();choose(name);}};
     world.append(pin);
   }
   const reset=()=>{actor=sector=active=locationFilter='';tracked=false;renderPage();};
   const controls=heading('Campaign atlas','Documented campaigns · Locations indicate reported targeting, independent of current activity.',
    field('Actor',[['','All actors'],...unique(dossiers.map(d=>d.actor)).sort().map(a=>[a,a])],actor,v=>{actor=v;locationFilter='';renderPage();}),
    field('Industry',[['','All sectors'],...unique(dossiers.flatMap(d=>d.sectors)).sort().map(v=>[v,v])],sector,setSector),
    button('control'+(tracked?' primary':''),()=>{tracked=!tracked;locationFilter='';renderPage();},'Following · '+follows.length),
    button('control',reset,'Reset'));
   const geo=el('section','surface geo',el('div','lineup',el('h2','',locationFilter||'Reported regions'),
     field('Region',[['','All regions'],...[...places.keys()].sort().map(v=>[v,v])],locationFilter,choose)),world,
     note('Region markers are approximate. An entry with no known location appears only in the list. Map data · Natural Earth.'));
   const profile=box();
   if(focus){
     const following=follows.includes(focus.actor);
     profile.append(el('div','lineup',tag(focus.id+' · '+focus.year),focus.actor==='Unattributed'?null:
       button('control',()=>{const next=following?follows.filter(a=>a!==focus.actor):[...follows,focus.actor];
       if(save('follows',next)){follows=next;renderPage();}},following?'Unfollow':'Follow actor')),
       el('h2','profileName',focus.name),el('strong','actor',focus.actor),note(focus.summary),
       el('div','tags',...focus.sectors.map(s=>tag(s))),note(focus.locations.map(x=>x[0]).join(' · ')||'Location unspecified'),
       focus.software.length?note('Reported software · '+focus.software.join(', ')):nullNode(),
       el('h3','','ATT&CK · Defensive checks'),
       ...focus.techniques.map(code=>el('div','tech',link('https://attack.mitre.org/techniques/'+code+'/',code+' · '+feed.techniques[code][0]),note(feed.techniques[code][1]))),
       el('div','deskTools',link(focus.url,'Campaign reference ↗'),focus.regional?link(focus.regional,'Regional advisory ↗'):null));
   }else profile.append(empty('No campaigns match. Try another filter.'));
   const list=el('div','surface dossiers',el('h2','',selected.length+(selected.length===1?' campaign record':' campaign records')),
    ...selected.map(d=>button('dossier'+(focus===d?' selected':''),()=>{active=d.id;renderPage();},
      el('span','',d.year),el('b','',d.name),el('span','quiet',d.actor))));
   const mentions=feed.mentions.filter(r=>!(actor||tracked||sector||locationFilter)||selected.some(d=>r.mentions.some(term=>[d.actor,...d.aliases,...d.software].includes(term))));
   const live=el('section','surface mentions',el('h2','','Names in recent reporting'),
     note('These are text matches. A name or tool alone does not establish attribution to a campaign.'),
     ...mentions.map(r=>el('article','mention',link(r.link,r.title),note(r.source+' · '+when(r.time)),
       el('div','tags',...r.mentions.map(t=>tag(t,'violet')),...r.techniques.map(t=>link('https://attack.mitre.org/techniques/'+t+'/',t))))));
   if(!mentions.length)live.append(empty('No matching mentions in the latest reports.'));
   desk.append(controls,el('div','atlasGrid',el('div','column',geo,list),el('div','column',profile,live)));
 }
 function compare(version,range){
   if(!/^\d+(\.\d+)*$/.test(version)||!range)return null;
   let hit=true;
   for(const clause of range.split(',')){
     const parts=clause.trim().match(/^(>=|<=|=|<|>)?\s*(\d+(?:\.\d+)*)$/);
     if(!parts)return null;
     const a=version.split('.'),b=parts[2].split('.');
     let diff=0;
     for(let i=0;i<Math.max(a.length,b.length);i++){
       const x=Number(a[i]||0),y=Number(b[i]||0);
       if(!Number.isSafeInteger(x)||!Number.isSafeInteger(y))return null;
       diff=x-y;if(diff)break;
     }
     hit=hit&&({'>':diff>0,'<':diff<0,'>=':diff>=0,'<=':diff<=0,'=':diff===0})[parts[1]||'='];
   }
   return hit;
 }
 function assets(){
   const input=el('textarea','assetBox');input.rows=7;input.maxLength=12000;input.spellcheck=false;
   input.setAttribute('aria-label','Personal products and versions');
   input.placeholder='Chrome | 157.0.8103.50\nKeycloak | 25.0.1\nnpm:axios | 1.4.0';
   input.value=inventory.join('\n');
   const count=el('p','quiet',inventory.length+(inventory.length===1?' product':' products')+' stored in this browser');
   count.setAttribute('role','status');
   const results=box();
   function draw(){
     const rows=[];
     for(const asset of inventory){
       const [raw,version='']=asset.split('|').map(t=>t.trim());
       const [ecosystem,name]=raw.includes(':')?raw.split(':'):['',raw];
       const pattern=new RegExp('(^|[^a-z0-9])'+name.replace(/[.*+?^$()|[\]\\]/g,'\\$&')+'($|[^a-z0-9])','i');
       const seen=new Set();
       for(const r of feed.review){
         if(seen.has(r.cve))continue;
         const pkgs=(feed.packages[r.cve]||[]).filter(p=>p.name.toLowerCase()===name.toLowerCase()&&(!ecosystem||p.ecosystem?.toLowerCase()===ecosystem.toLowerCase()));
         if(!pkgs.length&&(ecosystem||!pattern.test([r.vendor,r.product,r.title].join(' '))))continue;
         const values=pkgs.map(p=>compare(version,p.affected));
         const status=values.includes(true)?'In reported range':(!values.length||values.includes(null))?'Verify version':'Outside reported range';
         seen.add(r.cve);
         rows.push(el('div','assetResult',el('div','lineup',rowButton(r.cve),tag(status,values.includes(true)?'red':'amber')),
           el('b','',asset),link(r.link,r.title),...pkgs.map(p=>note(p.ecosystem+' · '+(p.affected||'Check advisory')+(p.fixed?' · First fixed '+p.fixed:'')))));
       }
     }
     results.replaceChildren(el('h2','',rows.length+(rows.length===1?' product match':' product matches')),...rows);
     if(!rows.length)results.append(empty(inventory.length?'No matches in this window. Coverage is limited to reported products.':'Add a product to start matching.'));
   }
   const apply=button('control primary',()=>{
     const next=unique(input.value.split('\n').map(v=>v.trim()).filter(Boolean));
     if(next.length>100||next.some(x=>!/^([^:|]{1,32}:)?[^:|]{1,128}(\s*\|\s*[^|]{1,64})?$/.test(x)||!x.split('|')[0].trim())){
       count.textContent='Use up to 100 lines. Enter one product and optionally a version per line.';return;}
     if(save('inventory',next)){inventory=next;count.textContent=inventory.length+(inventory.length===1?' product':' products')+' saved locally';draw();}
   },'Save and match');
   desk.append(heading('My inventory','Your list stays in this browser. Clearing browser data removes it.'),
     el('div','atlasGrid inventory',box(el('h2','','Installed software'),note('One product per line. Separate the version with | and optionally prefix the ecosystem with a colon.'),input,
        el('div','lineup',apply,count),note('Numeric releases are compared with simple GitHub advisory ranges. A product name, complex version, or unsupported range needs manual review. Check the publisher before acting.')),results));
   draw();
 }
 function weekly(edition=''){
   const content=feed.editions?.[edition]||feed.weekly;
   const picker=field('Report edition',[['','Latest 7 days'],...Object.keys(feed.editions||{}).sort().reverse().map(d=>[d,d+' UTC'])],edition,v=>{desk.replaceChildren();weekly(v);});
   const download=button('control primary',()=>{
     const url=URL.createObjectURL(new Blob([content],{type:'text/markdown;charset=utf-8'}));
     const a=el('a','');a.href=url;a.download='threat-intel-'+(edition||feed.generated.slice(0,10))+'.md';a.click();setTimeout(()=>URL.revokeObjectURL(url),5000);
   },'Download report');
   const report=el('article','surface weekly');
   for(const text of content.split('\n')){
     if(!text.trim()||text.startsWith('# '))continue;
     if(text.startsWith('## ')){report.append(el('h2','',text.slice(3)));continue;}
     const source=text.match(/ <(https:\/\/[^<> ]+)>$/);
     report.append(el('p','',text.replace(/^- /,'').replace(/ <https:\/\/[^<> ]+>$/,''),source?link(source[1],'Source ↗'):null));
   }
   desk.append(heading('Weekly briefing',edition?'Edition · '+edition:'Seven days ending '+when(feed.generated),picker,download,button('control',()=>window.print(),'Print / PDF')),report);
 }
 function renderPage(){
   desk.replaceChildren();
   if(current==='live')return;
   if(!feed?.review){desk.append(empty('Waiting for the updated public data feed.'));return;}
   ({changes,warnings,sources,inventory:assets,campaigns:atlas,weekly})[current]();
 }
 function route(){
   const hash=location.hash.slice(1),c=hash.match(/^cve\/(CVE-\d{4}-\d{4,12})$/i);
   current=Object.hasOwn(routes,hash)?hash:c?'changes':'live';
   search='';desk.hidden=current==='live';$('radar').hidden=!desk.hidden;$('q').hidden=!desk.hidden;
   nav.replaceChildren(...Object.entries(routes).map(([id,label])=>{
     const a=el('a','',label);a.href='#'+id;if(id===current)a.setAttribute('aria-current','page');return a;
   }));
   nav.querySelector('[aria-current]').scrollIntoView({block:'nearest',inline:'nearest'});
   if(current==='live'&&feed){layout();wake();}
   renderPage();
   if(c&&feed?.review)openCase(c[1].toUpperCase());
 }
 window.addEventListener('hashchange',route);
 window.addEventListener('monitorupdate',()=>{
   if(!latest){latest=feed.generated;route();return;}
   if(latest===feed.generated)return;
   latest=feed.generated;
   if(current!=='inventory'&&!desk.contains(document.activeElement))renderPage();
 });
 if(feed)latest=feed.generated;
 route();
})();
