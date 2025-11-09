/*
  app.js multi-pages
  - État partagé via localStorage entre: Sources, Modèles, Intelligence, Actions.
  - Chaque page n'initialise que ses propres contrôles.
  - Fonctions robustes: ignorent les éléments DOM manquants.
*/

const page = document.body.dataset.page || 'sources'
// --- État en mémoire (sera chargé / sauvegardé)
let sources = { logs: [], osint: [], feeds: [] }
let modelsQueue = []
let modelResults = []
let intelItems = []
let actionsApplied = false
let actionChipState = {} // clé: ioc -> tableau d'états par action
let falsePositive = {} // clé: ioc -> booléen
let tlpLevel = 'TLP:GREEN'

// --- Sélecteurs conditionnels
const logsList = document.getElementById('logs-list')
const osintList = document.getElementById('osint-list')
const feedsList = document.getElementById('feeds-list')
const modelsArea = document.getElementById('models-area')
const intelArea = document.getElementById('intel-area')
const chartCanvas = document.getElementById('chart')
const ctx = chartCanvas ? chartCanvas.getContext('2d') : null

// --- Utilitaires aléatoires
function randInt(min,max){return Math.floor(Math.random()*(max-min+1))+min}
function randChoice(arr){return arr[randInt(0,arr.length-1)]}
function makeIP(){return `${randInt(1,223)}.${randInt(0,255)}.${randInt(0,255)}.${randInt(1,254)}`}
function makeDomain(){const d=['malicious','phish','update','secure','login','free']; return `${randChoice(d)}-${randInt(10,999)}.example.com`}
function makeHash(){const chars='abcdef0123456789'; let h=''; for(let i=0;i<32;i++) h+=chars[randInt(0,chars.length-1)]; return h}
function makePost(){const actors=['APT28','ShadowCrew','AnonOps','ScammerX']; const verbs=['déclare','partage','cherche','lance']; return `${randChoice(actors)} ${randChoice(verbs)} des informations sur ${randChoice(['un exploit','une fuite','un C2'])}`}

// --- Persistence
function persist(){
  localStorage.setItem('cti_state', JSON.stringify({sources,modelsQueue,modelResults,intelItems,actionsApplied,actionChipState,falsePositive,tlpLevel}))
}
function load(){
  const raw = localStorage.getItem('cti_state'); if(!raw) return
  try{
    const obj = JSON.parse(raw)
    sources = obj.sources||sources
    modelsQueue = obj.modelsQueue||[]
    modelResults = obj.modelResults||[]
    intelItems = obj.intelItems||[]
    actionsApplied = obj.actionsApplied||false
    actionChipState = obj.actionChipState||{}
    falsePositive = obj.falsePositive||{}
    tlpLevel = obj.tlpLevel||'TLP:GREEN'
  }catch(e){ console.warn('État illisible', e) }
}
load()

// --- Génération de données pour une source
function generateFor(source){
  const n = randInt(3,5), items=[]
  for(let i=0;i<n;i++){
    let item
    if(source==='logs'){
      const t = randInt(0,2)
      if(t===0) item = {type:'ip', value:makeIP(), origin:'logs', meta:'fail-login'}
      if(t===1) item = {type:'domain', value:makeDomain(), origin:'logs', meta:'http-request'}
      if(t===2) item = {type:'hash', value:makeHash(), origin:'logs', meta:'file-md5'}
    } else if(source==='osint'){
      item = {type:'post', value:makePost(), origin:'osint', meta:randChoice(['forum','tweet','paste'])}
    } else {
      const t = randInt(0,2)
      if(t===0) item = {type:'ip', value:makeIP(), origin:'feeds', meta:'threat-feed'}
      if(t===1) item = {type:'domain', value:makeDomain(), origin:'feeds', meta:'threat-feed'}
      if(t===2) item = {type:'hash', value:makeHash(), origin:'feeds', meta:'threat-feed'}
    }
    items.push(item)
  }
  sources[source].push(...items)
  persist()
  renderSource(source)
  showToast(`${items.length} éléments ajoutés à ${source}`)
}

function renderSource(source){
  const container = {logs:logsList,osint:osintList,feeds:feedsList}[source]
  if(!container) return
  container.innerHTML=''
  sources[source].forEach((it,idx)=>{
    const el=document.createElement('div')
    el.className='data-item'
    el.dataset.idx=idx; el.dataset.source=source
    el.innerHTML=`${it.type.toUpperCase()}: <strong>${it.value}</strong><small>${it.meta}</small>`
    container.appendChild(el)
  })
}

// Collecter (Sources -> file modèles)
function collectData(){
  const total = sources.logs.length + sources.osint.length + sources.feeds.length
  if(total===0){ showToast('Aucune donnée à collecter'); return }
  // Empiler dans modelsQueue
  modelsQueue.push(...sources.logs, ...sources.osint, ...sources.feeds)
  sources.logs=[]; sources.osint=[]; sources.feeds=[]
  persist()
  renderSource('logs'); renderSource('osint'); renderSource('feeds')
  showToast('Données collectées (passer à Modèles)')
  // Navigation automatique vers la page Modèles après action utilisateur
  setTimeout(()=>{ window.location.href='models.html' }, 700)
}

function flashModels(msg){ if(modelsArea) modelsArea.innerHTML = `<div class="models-prompt">${msg}</div>` }

function renderModels(){
  if(!modelsArea) return
  modelsArea.innerHTML=''
  if(modelsQueue.length===0){ flashModels('Aucun élément en file'); return }
  modelsQueue.forEach(it=>{
    const el=document.createElement('div')
    el.className='model-result fadeUp'
    el.innerHTML=`<strong>${it.type.toUpperCase()}</strong> ${it.value} <small>${it.origin} • ${it.meta}</small>`
    modelsArea.appendChild(el)
  })
}

function runModels(){
  if(modelsQueue.length===0){ flashModels('File vide — collectez d\'abord'); return }
  modelResults=[]
  while(modelsQueue.length){
    const it=modelsQueue.shift()
    let r={ioc:it.value,ioc_type:it.type,origin:it.origin,confidence:'low',threat_type:'unknown',details:[]}
    if(it.type==='hash'){r.threat_type='malware';r.confidence='high';r.details.push('hash détecté')}
    if(it.type==='ip'){
      if(it.origin==='logs' && it.meta==='fail-login'){r.threat_type='brute-force';r.confidence='medium'}
      if(it.origin==='feeds'){r.threat_type='command-and-control';r.confidence='high'}
    }
    if(it.type==='domain') r.threat_type = it.value.includes('phish')? 'phishing':'suspicious-domain'
    if(it.type==='post'){const a=/([A-Za-z0-9_-]{3,})/.exec(it.value); r.threat_type='osint-mention'; r.details.push('acteur: '+(a?a[1]:'inconnu')); r.confidence='medium'}
    modelResults.push(r)
  }
  persist()
  renderModelResults(); updateChart(); showToast('Modèles exécutés')
  // Navigation automatique vers la page Intelligence après action utilisateur
  setTimeout(()=>{ window.location.href='intelligence.html' }, 800)
}

function renderModelResults(){
  if(!modelsArea) return
  modelsArea.innerHTML=''
  modelResults.forEach(r=>{
    const el=document.createElement('div')
    el.className='model-result fadeUp'
    el.innerHTML=`<strong>${r.threat_type.toUpperCase()}</strong> ${r.ioc} <small>${r.origin} • ${r.confidence}</small>`
    modelsArea.appendChild(el)
  })
}

function computeSeverity(item){
  if(item.ioc_type==='hash') return 'High'
  if(['command-and-control','malware'].includes(item.threat_type)) return 'High'
  if(item.count>1) return 'High'
  if(item.threat_type.includes('brute')) return 'Medium'
  return 'Low'
}
// Mapping MITRE ATT&CK simplifié
function mapThreatToTechnique(threat){
  const m={
    'command-and-control':{id:'T1071',name:'Application Layer Protocol'},
    'malware':{id:'T1059',name:'Command and Scripting Interpreter'},
    'brute-force':{id:'T1110',name:'Brute Force'},
    'phishing':{id:'T1566',name:'Phishing'},
    'suspicious-domain':{id:'T1568',name:'DNS Tunneling'},
    'osint-mention':{id:'T1598',name:'Gather Victim Identity Information'},
    'unknown':{id:'T1046',name:'Network Service Discovery'}
  }
  return m[threat] || {id:'T1589',name:'Reconnaissance'}
}
// Score 0-100 basé sur sévérité, occurrences et origine
function computeScore(item){
  let base = item.severity==='High'?70: item.severity==='Medium'?45:20
  base += Math.min(20, (item.count||1)*5)
  if(item.origin==='feeds') base+=10
  if(item.origin==='logs' && item.severity!=='Low') base+=5
  return Math.min(100, base)
}
function suggestedActions(sev){
  if(sev==='High') return ['Bloquer IP/domain','Alerter SOC','Partager sur MISP']
  if(sev==='Medium') return ['Surveiller','Créer alerte SIEM']
  return ['Surveillance passive']
}

function generateIntelligence(){
  if(modelResults.length===0){ if(intelArea) intelArea.innerHTML='<div class="intel-prompt">Aucun résultat — exécutez les modèles.</div>'; return }
  const iocs={}; intelItems=[]
  modelResults.forEach(r=>{ const k=`${r.ioc_type}:${r.ioc}`; if(!iocs[k]) iocs[k]={...r,count:0}; iocs[k].count++ })
  if(intelArea){ intelArea.innerHTML=''; }
  Object.values(iocs).forEach(item=>{
    const sev=computeSeverity(item)
    if(intelArea){
      const card=document.createElement('div')
      card.className='intel-card fadeUp '+(sev==='High'?'sev-high':sev==='Medium'?'sev-medium':'sev-low')
      const tech = mapThreatToTechnique(item.threat_type)
      const score = computeScore({...item,severity:sev})
      card.innerHTML=`<div class="intel-head"><strong>${item.ioc_type.toUpperCase()}</strong> ${item.ioc} <span class="tlp-badge">${tlpLevel}</span></div>
      <div>Type: <em>${item.threat_type}</em> • Technique: <span class="tech-ref" title="${tech.name}">${tech.id}</span></div>
      <div>Sévérité: <span class=\"severity-${sev.toLowerCase()}\">${sev}</span> • Score: <span class="score-val">${score}</span></div>
      <div>Actions suggérées: ${suggestedActions(sev).join(', ')}</div>
      <button class="fp-toggle" data-ioc="${item.ioc}">Marquer faux positif</button>`
      intelArea.appendChild(card)
    }
    const tech = mapThreatToTechnique(item.threat_type)
    const score = computeScore({...item,severity:sev})
    intelItems.push({...item,severity:sev,actions:suggestedActions(sev),technique:tech,score})
    if(!actionChipState[item.ioc]) actionChipState[item.ioc] = suggestedActions(sev).map(()=>false)
    if(falsePositive[item.ioc]===undefined) falsePositive[item.ioc]=false
  })
  persist(); showToast('Intelligence générée'); updateChart()
  // Navigation automatique vers la page Actions après action utilisateur
  setTimeout(()=>{ window.location.href='actions.html' }, 900)
}
// Rendu depuis état existant (sans recalcul)
function renderIntelFromState(){
  if(!intelArea) return
  intelArea.innerHTML=''
  intelItems.forEach(item=>{
    const sev=item.severity
    const card=document.createElement('div')
    card.className='intel-card fadeUp '+(sev==='High'?'sev-high':sev==='Medium'?'sev-medium':'sev-low')
    card.innerHTML=`<div class="intel-head"><strong>${item.ioc_type.toUpperCase()}</strong> ${item.ioc} <span class="tlp-badge">${tlpLevel}</span></div>
    <div>Type: <em>${item.threat_type}</em> • Technique: <span class="tech-ref" title="${item.technique?.name||''}">${item.technique?.id||'-'}</span></div>
    <div>Sévérité: <span class=\"severity-${sev.toLowerCase()}\">${sev}</span> • Score: <span class="score-val">${item.score||0}</span></div>
    <div>Actions suggérées: ${item.actions.join(', ')}</div>
    <button class="fp-toggle" data-ioc="${item.ioc}">${falsePositive[item.ioc]?'Annuler faux positif':'Marquer faux positif'}</button>`
    intelArea.appendChild(card)
  })
  // Bind faux positif toggles
  intelArea.querySelectorAll('.fp-toggle').forEach(btn=>{
    btn.addEventListener('click',()=>{
      const ioc = btn.dataset.ioc
      falsePositive[ioc]=!falsePositive[ioc]
      btn.textContent = falsePositive[ioc]?'Annuler faux positif':'Marquer faux positif'
      persist(); renderIntelFromState(); updateProgressUI(); showToast(falsePositive[ioc]?'Faux positif marqué':'Faux positif retiré')
    })
  })
}

function applyActions(){
  if(intelItems.length===0){ logAction('Aucune intelligence disponible'); return }
  // Marque toutes les actions comme faites
  Object.keys(actionChipState).forEach(ioc=>{
    actionChipState[ioc] = actionChipState[ioc].map(()=>true)
  })
  actionsApplied = true
  renderActionCenter()
  logAction('Toutes les actions marquées comme appliquées')
  showToast('Actions appliquées')
  persist(); updateProgressUI()
}

function logAction(msg){
  const c=document.getElementById('actions-log'); if(!c) return
  const el=document.createElement('div'); el.className='action-item'; el.textContent=msg; c.appendChild(el)
}

function abbrevThreatLabel(k){
  const map={
    'command-and-control':'C2',
    'suspicious-domain':'SuspDom',
    'osint-mention':'OSINT',
    'brute-force':'Brute',
    'phishing':'Phishing',
    'malware':'Malware',
    'unknown':'Inconnu'
  }
  if(map[k]) return map[k]
  if(k.length<=10) return k
  const parts=k.split(/[^a-zA-Z0-9]+/).filter(Boolean)
  if(parts.length>1){
    const s=parts.map(p=>p[0]).join('').toUpperCase()
    return s.length>=2? s : k.slice(0,10)
  }
  return k.slice(0,10)
}

function updateChart(){
  if(!ctx) return
  const counts={}; modelResults.forEach(r=> counts[r.threat_type]=(counts[r.threat_type]||0)+1)
  ctx.clearRect(0,0,chartCanvas.width,chartCanvas.height)
  const keys=Object.keys(counts)
  if(!keys.length){ ctx.fillStyle='#7b8794'; ctx.font='12px sans-serif'; ctx.fillText('Pas encore d\'attaques détectées',10,20); return }
  const max=Math.max(...Object.values(counts))
  const gap=8
  const left=10
  const bottom = keys.length>5 ? 60 : 30
  const chartH = chartCanvas.height - bottom - 10
  const barW=Math.max(6, Math.floor((chartCanvas.width - left - (gap*(keys.length-1)))/keys.length))
  const palette=['#2dd4bf','#7c84ff','#f59e0b','#ef4444','#10b981','#e879f9','#22d3ee','#f97316','#84cc16','#a855f7']
  const legendId='chart-legend'
  let legend=document.getElementById(legendId)
  if(!legend && chartCanvas){ legend=document.createElement('div'); legend.id=legendId; legend.className='chart-legend'; chartCanvas.insertAdjacentElement('afterend', legend) }
  if(legend){ legend.innerHTML='' }
  keys.forEach((k,i)=>{
    const val=counts[k]
    const h=max===0? 0 : Math.max(2,(val/max)*chartH)
    const x=left + i*(barW+gap)
    const y=10 + (chartH - h)
    const color=palette[i % palette.length]
    ctx.fillStyle=color
    ctx.fillRect(x,y,barW,h)
    ctx.fillStyle='#dfeaf2'
    ctx.font='11px sans-serif'
    ctx.textAlign='center'
    ctx.fillText(String(val), x+barW/2, Math.max(20, y-4))
    const label=abbrevThreatLabel(k)
    ctx.save()
    ctx.translate(x+barW/2, chartCanvas.height-4)
    if(keys.length>4){ ctx.rotate(-Math.PI/4) }
    ctx.fillText(label, 0, 0)
    ctx.restore()
    if(legend){
      const item=document.createElement('div')
      item.className='legend-item'
      const sw=document.createElement('span'); sw.className='swatch'; sw.style.background=color
      const txt=document.createElement('span'); txt.textContent=k
      item.appendChild(sw); item.appendChild(txt)
      legend.appendChild(item)
    }
  })
}

function resetAll(){
  sources={logs:[],osint:[],feeds:[]}; modelsQueue=[]; modelResults=[]; intelItems=[]; persist()
  renderSource('logs'); renderSource('osint'); renderSource('feeds'); renderModels(); updateChart();
  if(intelArea) intelArea.innerHTML='<div class="intel-prompt">Résultats seront affichés ici</div>'
  const al=document.getElementById('actions-log'); if(al) al.innerHTML='<div class="actions-prompt">Aucune action appliquée pour le moment.</div>'
  showToast('Réinitialisé')
  actionsApplied = false
  updateProgressUI(); persist()
}

// --- Toast
let toastTimer
function showToast(message){ const t=document.getElementById('toast'); if(!t) return; t.textContent=message; t.classList.add('show'); clearTimeout(toastTimer); toastTimer=setTimeout(()=>t.classList.remove('show'),2000) }

// --- Export JSON
function exportJSON(){ if(!intelItems.length){ showToast('Rien à exporter'); return } const blob=new Blob([JSON.stringify({generatedAt:new Date().toISOString(),items:intelItems},null,2)],{type:'application/json'}); const url=URL.createObjectURL(blob); const a=document.createElement('a'); a.href=url; a.download='intelligence.json'; document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url); showToast('Export réalisé') }
function exportJSON(){
  if(!intelItems.length){ showToast('Rien à exporter'); return }
  const payload = {generatedAt:new Date().toISOString(), tlp:tlpLevel, items:intelItems.map(it=>({...it,falsePositive:falsePositive[it.ioc]||false}))}
  const blob=new Blob([JSON.stringify(payload,null,2)],{type:'application/json'})
  const url=URL.createObjectURL(blob)
  const a=document.createElement('a'); a.href=url; a.download='intelligence.json'; document.body.appendChild(a); a.click(); a.remove(); URL.revokeObjectURL(url); showToast('Export réalisé')
}

// --- Binding dynamique selon page ---
if(page==='sources'){
  document.querySelectorAll('.source-btn').forEach(b=> b.addEventListener('click',()=>generateFor(b.dataset.source)))
  const c=document.getElementById('collectBtn'); c && c.addEventListener('click', collectData)
}
if(page==='models'){
  const r=document.getElementById('runModelsBtn'); r && r.addEventListener('click', runModels); renderModels()
}
if(page==='intelligence'){
  const g=document.getElementById('genIntelBtn'); g && g.addEventListener('click', generateIntelligence); updateChart();
  const e=document.getElementById('exportBtn'); e && e.addEventListener('click', exportJSON)
  // TLP selector
  document.querySelectorAll('.tlp-select button').forEach(btn=>{
    if(btn.dataset.tlp===tlpLevel) btn.classList.add('active')
    btn.addEventListener('click',()=>{
      document.querySelectorAll('.tlp-select button').forEach(b=>b.classList.remove('active'))
      btn.classList.add('active'); tlpLevel=btn.dataset.tlp; persist(); renderIntelFromState(); showToast('TLP changé: '+tlpLevel)
    })
  })
  // si déjà des résultats charger affichage
  if(intelItems.length) renderIntelFromState()
}
if(page==='actions'){
  const a=document.getElementById('applyActionsBtn'); a && a.addEventListener('click', applyActions)
  if(intelItems.length) { renderActionCenter(); logAction('Intelligence prête pour actions') } else { renderActionCenter() }
  bindFilterButtons()
}
const reset=document.getElementById('resetBtn'); reset && reset.addEventListener('click', resetAll)

// Rendu initial basique pour sources
renderSource('logs'); renderSource('osint'); renderSource('feeds')
updateProgressUI()
console.log('CTI multi-pages chargé (page:', page, ')')

// --- Progression globale
function currentStep(){
  const activeIntel = intelItems.filter(it=> !falsePositive[it.ioc])
  const allDone = activeIntel.length && activeIntel.every(it=> (actionChipState[it.ioc]||[]).every(v=>v))
  if(allDone) return 4
  if(activeIntel.length) return 3
  if(modelResults.length) return 2
  if(modelsQueue.length) return 1.5
  if(sources.logs.length||sources.osint.length||sources.feeds.length) return 1
  return 0
}
function updateProgressUI(){
  const fill=document.getElementById('progressFill')
  const label=document.getElementById('progressLabel')
  const tl=document.getElementById('timeline')
  if(!fill||!label||!tl) return
  const step=currentStep()
  const percent = Math.min(100, Math.round((step/4)*100))
  fill.style.width = percent + '%'
  label.textContent = 'Progression: '+percent+'%'
  tl.querySelectorAll('.step').forEach(s=>{
    const num=parseInt(s.dataset.step)
    s.classList.remove('active','done')
    if(num < step) s.classList.add('done')
    if(Math.round(step) === num) s.classList.add('active')
  })
}

// --- Rendu centre d'actions ---
function renderActionCenter(){
  const container = document.getElementById('actions-center'); if(!container) return
  container.innerHTML=''
  if(!intelItems.length){ container.innerHTML='<div class="empty-placeholder">Aucune intelligence. Allez sur la page Intelligence.</div>'; return }
  const activeFilter = document.querySelector('.filter-btn.active')?.dataset.filter || 'all'
  const filtered = intelItems.filter(it=>{
    if(falsePositive[it.ioc]) return false
    if(activeFilter==='all') return true
    if(activeFilter==='High' || activeFilter==='Medium' || activeFilter==='Low') return it.severity===activeFilter
    if(activeFilter==='critical') return (it.severity==='High' && (it.score||0)>=70)
    if(activeFilter==='untreated'){
      const states = actionChipState[it.ioc]||[]
      return states.some(v=>!v)
    }
    return true
  })
  filtered.forEach(it=>{
    const card=document.createElement('div')
    card.className='action-card'
    const sevClass = it.severity.toLowerCase()
    const header=document.createElement('div')
    header.className='card-header'
    header.innerHTML=`<strong>${it.ioc_type.toUpperCase()}</strong> <span class="badge ${sevClass}">${it.severity}</span>`
    const body=document.createElement('div')
    body.className='card-body'
    const meta=document.createElement('div')
    meta.style.fontSize='12px'; meta.style.marginBottom='8px'; meta.textContent=it.ioc
    const chipsWrap=document.createElement('div')
    chipsWrap.className='chips'
    const chipStates = actionChipState[it.ioc] || it.actions.map(()=>false)
    it.actions.forEach((act,idx)=>{
      const chip=document.createElement('div')
      chip.className='chip'+(chipStates[idx]?' done':'')
      chip.innerHTML=`<span class="icon">${chipStates[idx]?'✔':'⚙️'}</span>${act}`
      chip.addEventListener('click',()=>{
        chipStates[idx]=!chipStates[idx]
        actionChipState[it.ioc]=chipStates
        chip.className='chip'+(chipStates[idx]?' done':'')
        chip.querySelector('.icon').textContent = chipStates[idx]?'✔':'⚙️'
        persist(); updateProgressUI(); logAction(`${act} sur ${it.ioc} => ${chipStates[idx]?'FAIT':'ANNULÉ'}`)
      })
      chipsWrap.appendChild(chip)
    })
    // Chip faux positif
    const fpChip=document.createElement('div')
    fpChip.className='chip fp'+(falsePositive[it.ioc]?' done':'')
    fpChip.innerHTML=`<span class="icon">${falsePositive[it.ioc]?'✖':'🚫'}</span>Faux positif`
    fpChip.addEventListener('click',()=>{
      falsePositive[it.ioc]=!falsePositive[it.ioc]
      persist(); renderActionCenter(); updateProgressUI(); logAction(`Marqué ${it.ioc} comme ${falsePositive[it.ioc]?'FAUX POSITIF':'VALIDE'}`)
    })
    chipsWrap.appendChild(fpChip)
    body.appendChild(meta); body.appendChild(chipsWrap)
    card.appendChild(header); card.appendChild(body)
    container.appendChild(card)
  })
}

function bindFilterButtons(){
  document.querySelectorAll('.filter-btn').forEach(btn=>{
    btn.addEventListener('click',()=>{
      document.querySelectorAll('.filter-btn').forEach(b=>b.classList.remove('active'))
      btn.classList.add('active')
      renderActionCenter()
    })
  })
}
