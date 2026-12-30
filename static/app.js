const CSRF = document.querySelector('meta[name=csrf]').content;
function toast(msg){
  const t=document.getElementById('toast'); t.textContent=msg; t.classList.add('show');
  clearTimeout(t._h); t._h=setTimeout(()=>t.classList.remove('show'),3200);
}
async function api(url, data){
  const r=await fetch(url,{method:'POST',headers:{'Content-Type':'application/json','X-CSRF-Token':CSRF},
    body:JSON.stringify(data||{})});
  const j=await r.json().catch(()=>({ok:false,msg:'Server error'}));
  toast(j.msg||(j.ok?'Done':'Failed'));
  return j;
}
async function power(id,action,reload=true){
  const j=await api(`/api/workspaces/${id}/power`,{action});
  if(j.ok && reload) setTimeout(()=>location.reload(),600);
  return j;
}
function openModal(id){document.getElementById(id).classList.add('open')}
function closeModal(id){document.getElementById(id).classList.remove('open')}
document.querySelectorAll('.modal-bg').forEach(m=>m.addEventListener('click',e=>{if(e.target===m)m.classList.remove('open')}));

async function createWorkspace(ev){
  ev.preventDefault();
  const f=ev.target;
  const j=await api('/api/workspaces',{name:f.name.value,main_file:f.main_file.value,start_command:f.start_command.value});
  if(j.ok) location.href='/workspace/'+j.id;
}
async function deleteWorkspace(id,name){
  if(!confirm(`Delete workspace "${name}" and all its files?`))return;
  const j=await api(`/api/workspaces/${id}/delete`);
  if(j.ok) setTimeout(()=>location.href='/servers',600);
}
function toggleTheme(){
  const light=document.documentElement.classList.toggle('light');
  try{localStorage.setItem('nc_theme',light?'light':'dark')}catch(e){}
}
document.addEventListener('click',e=>{
  const a=e.target.closest('a[href^="/"]');
  if(a && !a.href.endsWith('#')){
    const bar=document.getElementById('progressBar');
    if(bar){bar.classList.add('on');bar.style.width='72%';}
  }
});
window.addEventListener('pageshow',()=>{
  const bar=document.getElementById('progressBar');
  if(bar){bar.style.width='100%';setTimeout(()=>{bar.classList.remove('on');bar.style.width='0'},250);}
});
// KPI count-up animation
document.addEventListener('DOMContentLoaded',()=>{
  document.querySelectorAll('.kpi .value').forEach(el=>{
    const node=[...el.childNodes].find(n=>n.nodeType===3&&/\d/.test(n.textContent));
    if(!node)return;
    const target=parseFloat(node.textContent.replace(/[^\d.]/g,''));
    if(!target||target<2)return;
    const dec=node.textContent.includes('.')?2:0; const t0=performance.now();
    const tick=t=>{const p=Math.min((t-t0)/900,1);
      node.textContent=(target*(1-Math.pow(1-p,3))).toFixed(dec);
      if(p<1)requestAnimationFrame(tick)};
    requestAnimationFrame(tick);
  });
});
