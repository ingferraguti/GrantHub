import { FormEvent, ReactNode, useCallback, useEffect, useMemo, useState } from 'react'
import { ApiClient, ApiError, Application, devIdentities, Identity, Me } from './api'

type View='dashboard'|'requests'|'new-request'|'approvals'|'technical'|'grants'|'applications'|'audit'
type Notice={kind:'success'|'error';text:string}|null

const labels:Record<string,string>={
  DRAFT:'Bozza',SUBMITTED:'Inserita',IN_PROGRESS:'In lavorazione',COMPLETED:'Conclusa',REJECTED:'Rifiutata',ERROR:'Errore',
  PENDING_APPROVAL:'In attesa approvazione',PENDING_SIGNATURE:'In attesa firma',PENDING_TECHNICAL_EXECUTION:'In attesa tecnico',
  IN_AUTOMATIC_EXECUTION:'Esecuzione automatica',IN_MANUAL_EXECUTION:'In lavorazione tecnica',INTEGRATION_ERROR:'Errore integrazione',
  ACTIVE:'Attiva',REVOKED:'Revocata',EXPIRED:'Scaduta',SUSPENDED:'Sospesa',MANUAL:'Manuale',AUTOMATIC:'Automatica',MIXED:'Mista'
}
const human=(value?:string)=>value?labels[value]||value.replaceAll('_',' ').toLowerCase(): '—'

function Status({value}:{value:string}){return <span className={`status status-${value.toLowerCase()}`}>{human(value)}</span>}
function Spinner(){return <div className="loader"><span></span>Caricamento…</div>}
function Empty({children}:{children:ReactNode}){return <div className="empty"><div className="empty-icon">◇</div>{children}</div>}
function Field({label,children,hint}:{label:string;children:ReactNode;hint?:string}){return <label className="field"><span>{label}</span>{children}{hint&&<small>{hint}</small>}</label>}

export default function App(){
  const [identities,setIdentities]=useState<Identity[]>([])
  const [userId,setUserId]=useState(localStorage.getItem('granthub-user')||'')
  const [me,setMe]=useState<Me|null>(null)
  const [view,setView]=useState<View>('dashboard')
  const [notice,setNotice]=useState<Notice>(null)
  const client=useMemo(()=>new ApiClient(userId),[userId])
  const notify=(kind:'success'|'error',text:string)=>{setNotice({kind,text});window.setTimeout(()=>setNotice(null),4500)}
  const permitted=(permission:string)=>me?.permissions.includes(permission)||false

  useEffect(()=>{devIdentities().then(data=>{setIdentities(data);if(!userId&&data[0])setUserId(data[0].id)}).catch(e=>notify('error',e.message))},[])
  useEffect(()=>{if(!userId)return;let active=true;localStorage.setItem('granthub-user',userId);client.get<Me>('/api/v1/me').then(profile=>active&&setMe(profile)).catch(e=>active&&notify('error',e.message));return()=>{active=false}},[client,userId])
  const switchUser=(nextUserId:string)=>{setNotice(null);setMe(null);setView('dashboard');setUserId(nextUserId)}

  const nav:Array<[View,string,string,boolean]>=[
    ['dashboard','Panoramica','⌂',true],['requests','Richieste','▤',true],['new-request','Nuova richiesta','＋',permitted('access-request.create.self')||permitted('access-request.create.others')],
    ['approvals','Da validare','✓',permitted('access-request.approve.processing')||permitted('access-request.approve.application')],
    ['technical','Coda tecnica','⚙',permitted('technical-execution.read')],['grants','Abilitazioni','◇',permitted('access-grant.read.self')||permitted('access-grant.read.scoped')||permitted('access-grant.read.all')],
    ['applications','Configurazione','⌘',permitted('application.configure')],['audit','Audit','◎',permitted('audit.read')]
  ]
  if(!me)return <div className="splash"><div className="brand-mark">G</div><h1>GrantHub</h1><Spinner/></div>

  return <div className="app-shell">
    <aside>
      <div className="brand"><div className="brand-mark">G</div><div><strong>GrantHub</strong><small>Access governance</small></div></div>
      <nav>{nav.filter(n=>n[3]).map(([id,label,icon])=><button key={id} className={view===id?'active':''} onClick={()=>setView(id)}><span>{icon}</span>{label}</button>)}</nav>
      <div className="security-note"><span>●</span><div><strong>Ambiente prototipo</strong><small>Solo dati sintetici</small></div></div>
    </aside>
    <main>
      <header>
        <div><h1>{nav.find(n=>n[0]===view)?.[1]}</h1><p>Governo centralizzato delle abilitazioni applicative</p></div>
        <div className="identity"><div className="avatar">{(me.display_name||me.username).slice(0,2).toUpperCase()}</div><select value={userId} onChange={e=>switchUser(e.target.value)} aria-label="Identità dimostrativa">{identities.map(i=><option key={i.id} value={i.id}>{i.display_name||i.username} · {i.roles||'nessun ruolo'}</option>)}</select></div>
      </header>
      {notice&&<div className={`notice ${notice.kind}`}>{notice.text}</div>}
      <section className="content">
        {view==='dashboard'&&<Dashboard client={client}/>}
        {view==='requests'&&<Requests client={client} me={me} notify={notify}/>}
        {view==='new-request'&&<NewRequest client={client} me={me} notify={notify} onDone={()=>setView('requests')}/>}
        {view==='approvals'&&<Approvals client={client} notify={notify}/>}
        {view==='technical'&&<Technical client={client} notify={notify}/>}
        {view==='grants'&&<Grants client={client} me={me} notify={notify}/>}
        {view==='applications'&&<Applications client={client} notify={notify}/>}
        {view==='audit'&&<Audit client={client}/>}
      </section>
    </main>
  </div>
}

function Dashboard({client}:{client:ApiClient}){
  const [data,setData]=useState<Record<string,any>|null>(null)
  useEffect(()=>{client.get<Record<string,any>>('/api/v1/dashboard').then(setData)},[client])
  if(!data)return <Spinner/>
  const summary=data.summary
  return <>
    <div className="hero"><div><span className="eyebrow">CONTROL ROOM</span><h2>Ogni accesso, motivato e tracciato.</h2><p>Controlla richieste, approvazioni e revoche da un unico punto.</p></div><div className="hero-orbit"><span>RBAC</span><span>ABAC</span><strong>GH</strong></div></div>
    {summary&&<div className="metrics">
      <Metric label="Richieste aperte" value={summary.open_requests} tone="blue"/><Metric label="Approvazioni" value={summary.pending_approvals} tone="amber"/><Metric label="Interventi tecnici" value={summary.pending_technical_executions} tone="violet"/><Metric label="Abilitazioni attive" value={summary.active_grants} tone="green"/>
    </div>}
    <div className="grid two"><div className="panel"><PanelTitle title="Richieste recenti" subtitle="Pratiche visibili nel tuo ambito"/>{data.my_requests?.items?.length?<RequestTable rows={data.my_requests.items}/>:<Empty>Nessuna richiesta visibile.</Empty>}</div>
    <div className="panel"><PanelTitle title="Attività da svolgere" subtitle="Code e notifiche personali"/>{data.technical_queue?.map((x:any)=><div className="activity" key={x.id}><span className="activity-dot violet"></span><div><strong>{x.application_name_snapshot}</strong><small>{x.request_number} · {x.first_name} {x.last_name}</small></div><Status value={x.status}/></div>)}{data.notifications?.map((x:any)=><div className="activity" key={x.id}><span className="activity-dot blue"></span><div><strong>{x.subject}</strong><small>{x.notification_type}</small></div></div>)}{!data.technical_queue?.length&&!data.notifications?.length&&<Empty>Nessuna attività in attesa.</Empty>}</div></div>
  </>
}
function Metric({label,value,tone}:{label:string;value:number;tone:string}){return <div className={`metric ${tone}`}><span>{label}</span><strong>{value}</strong><small>dato aggiornato</small></div>}
function PanelTitle({title,subtitle,actions}:{title:string;subtitle?:string;actions?:ReactNode}){return <div className="panel-title"><div><h3>{title}</h3>{subtitle&&<p>{subtitle}</p>}</div>{actions}</div>}

function Requests({client,me,notify}:{client:ApiClient;me:Me;notify:(k:'success'|'error',t:string)=>void}){
  const [data,setData]=useState<any>(null),[q,setQ]=useState(''),[detail,setDetail]=useState<any>(null)
  const load=useCallback(()=>client.get<any>(`/api/v1/requests?q=${encodeURIComponent(q)}`).then(setData).catch(e=>notify('error',e.message)),[client,q])
  useEffect(()=>{void load()},[client])
  return <div className="panel"><PanelTitle title="Registro richieste" subtitle="Vista filtrata in base a ruoli e ambiti" actions={<div className="search"><span>⌕</span><input placeholder="ID, utente, applicativo…" value={q} onChange={e=>setQ(e.target.value)} onKeyDown={e=>e.key==='Enter'&&load()}/></div>}/>{!data?<Spinner/>:data.items.length?<RequestTable rows={data.items} onOpen={(id)=>client.get(`/api/v1/requests/${id}`).then(setDetail).catch(e=>notify('error',e.message))}/>:<Empty>Nessuna richiesta corrisponde ai filtri.</Empty>}{detail&&<RequestModal detail={detail} me={me} onClose={()=>setDetail(null)}/>}</div>
}
function RequestTable({rows,onOpen}:{rows:any[];onOpen?:(id:string)=>void}){return <div className="table-wrap"><table><thead><tr><th>ID richiesta</th><th>Destinatario</th><th>Applicativi</th><th>Inserimento</th><th>Stato</th><th></th></tr></thead><tbody>{rows.map(r=><tr key={r.id}><td><strong className="mono">{r.request_number}</strong></td><td>{r.first_name} {r.last_name}<small className="cell-sub">{r.corporate_username}</small></td><td>{r.items?.map((i:any)=><span className="tag" key={i.id}>{i.application_name_snapshot}</span>)}</td><td>{new Date(r.created_at).toLocaleDateString('it-IT')}</td><td><Status value={r.status}/></td><td>{onOpen&&<button className="icon-button" onClick={()=>onOpen(r.id)}>→</button>}</td></tr>)}</tbody></table></div>}
function RequestModal({detail,me,onClose}:{detail:any;me:Me;onClose:()=>void}){return <div className="modal-backdrop" onMouseDown={e=>e.currentTarget===e.target&&onClose()}><div className="modal wide"><div className="modal-head"><div><span className="eyebrow">{detail.request_number}</span><h2>{detail.first_name} {detail.last_name}</h2><p>{detail.corporate_username} · {detail.company} · {detail.organization_unit_name||'Unità non indicata'}</p></div><button className="close" onClick={onClose}>×</button></div>{detail.items.map((item:any)=><div className="request-item" key={item.id}><div className="item-head"><div><h3>{item.application_name_snapshot}</h3><small>{human(item.planned_execution_mode)}</small></div><Status value={item.status}/></div><div className="detail-grid"><div><span>Ruoli</span><strong>{item.roles.map((r:any)=>r.name).join(', ')}</strong></div><div><span>Validità</span><strong>{item.valid_from} — {item.expires_at||'senza scadenza'}</strong></div><div><span>Finalità</span><strong>{item.purposes.map((p:any)=>p.name).join(', ')||'—'}</strong></div><div><span>Versione</span><strong>v{item.application_configuration_version}</strong></div></div>{item.form&&<div className="answers">{Object.entries(item.form.answers).map(([k,v])=><div key={k}><span>{k}</span><strong>{String(v)}</strong></div>)}</div>}<div className="timeline">{item.approvals.map((a:any)=><div key={a.id} className={a.status==='APPROVED'?'done':''}><span></span><div><strong>{human(a.approval_type)}</strong><small>{human(a.status)} {a.note&&`· ${a.note}`}</small></div></div>)}{item.executions.map((x:any)=><div key={x.id} className={x.status==='SUCCEEDED'?'done':''}><span></span><div><strong>Esecuzione {human(x.execution_mode)}</strong><small>{human(x.status)} {x.technical_notes&&`· ${x.technical_notes}`}</small></div></div>)}</div></div>)}</div></div>}

function NewRequest({client,me,notify,onDone}:{client:ApiClient;me:Me;notify:(k:'success'|'error',t:string)=>void;onDone:()=>void}){
  const [apps,setApps]=useState<Application[]>([]),[employees,setEmployees]=useState<any[]>([]),[refs,setRefs]=useState<any>({organization_units:[],purposes:[]}),[selected,setSelected]=useState<string[]>([]),[details,setDetails]=useState<Record<string,Application>>({}),[itemData,setItemData]=useState<Record<string,any>>({}),[target,setTarget]=useState(me.employee_profile_id||''),[reason,setReason]=useState(''),[busy,setBusy]=useState(false)
  useEffect(()=>{Promise.all([client.get<Application[]>('/api/v1/applications'),client.get<any[]>('/api/v1/employees'),client.get<any>('/api/v1/reference-data')]).then(([a,e,r])=>{setApps(a);setEmployees(e);setRefs(r)})},[client])
  const toggle=async(id:string)=>{if(selected.includes(id)){setSelected(x=>x.filter(v=>v!==id));return}const app=await client.get<Application>(`/api/v1/applications/${id}`);setDetails(d=>({...d,[id]:app}));setSelected(x=>[...x,id]);setItemData(d=>({...d,[id]:{role_ids:[],organization_unit_ids:[],purpose_ids:[],answers:{}}}))}
  const patchItem=(id:string,patch:any)=>setItemData(d=>({...d,[id]:{...d[id],...patch}}))
  const submit=async(e:FormEvent)=>{e.preventDefault();setBusy(true);try{await client.post('/api/v1/requests',{target_employee_id:target,general_reason:reason,submit:true,items:selected.map(id=>({application_id:id,...itemData[id]}))});notify('success','Richiesta inviata e workflow avviato.');onDone()}catch(err){notify('error',err instanceof ApiError?err.message:'Invio non riuscito')}finally{setBusy(false)}}
  return <form onSubmit={submit} className="flow-layout"><div className="flow-main"><div className="panel"><PanelTitle title="1. Destinatario" subtitle="I dati anagrafici provengono dalla directory sintetica"/><div className="form-grid"><Field label="Dipendente"><select value={target} onChange={e=>setTarget(e.target.value)}>{employees.map(e=><option value={e.id} key={e.id}>{e.last_name} {e.first_name} · {e.employee_number}</option>)}</select></Field><Field label="Motivazione generale"><input value={reason} onChange={e=>setReason(e.target.value)} placeholder="Descrivi la necessità di accesso" required/></Field></div></div>
  <div className="panel"><PanelTitle title="2. Applicativi" subtitle="Seleziona uno o più applicativi; ogni scheda ha il proprio form"/><div className="app-picker">{apps.map(a=><button type="button" key={a.id} onClick={()=>toggle(a.id)} className={selected.includes(a.id)?'selected':''}><span className="app-code">{a.code}</span><div><strong>{a.name}</strong><small>{human(a.provisioning_mode)} · criticità {a.criticality_level.toLowerCase()}</small></div><span className="check">{selected.includes(a.id)?'✓':'＋'}</span></button>)}</div></div>
  {selected.map(id=><RequestApplicationForm key={id} app={details[id]} data={itemData[id]} patch={p=>patchItem(id,p)} refs={refs}/>)}</div>
  <aside className="flow-summary"><div className="panel sticky"><span className="eyebrow">RIEPILOGO</span><h3>{selected.length} applicativ{selected.length===1?'o':'i'}</h3><p>{employees.find(e=>e.id===target)?.first_name} {employees.find(e=>e.id===target)?.last_name}</p>{selected.map(id=><div className="summary-row" key={id}><span>{details[id]?.code}</span><strong>{(itemData[id]?.role_ids||[]).length} ruoli</strong></div>)}<button className="primary full" disabled={busy||!selected.length}>{busy?'Invio…':'Invia richiesta'}</button><small className="privacy">I dati saranno visibili solo ai soggetti autorizzati.</small></div></aside></form>
}
function RequestApplicationForm({app,data,patch,refs}:{app?:Application;data:any;patch:(p:any)=>void;refs:any}){
  if(!app||!data)return <Spinner/>
  const toggleArray=(key:string,value:string)=>{const current=data[key]||[];patch({[key]:current.includes(value)?current.filter((x:string)=>x!==value):[...current,value]})}
  return <div className="panel app-form"><div className="item-head"><div><span className="app-code">{app.code}</span><h3>{app.name}</h3></div><span className="tag">workflow v{app.configuration_version}</span></div><div className="form-section"><h4>Ruoli richiesti</h4><div className="choice-grid">{app.roles?.map((r:any)=><label key={r.id} className={data.role_ids.includes(r.id)?'choice selected':'choice'}><input type="checkbox" checked={data.role_ids.includes(r.id)} onChange={()=>toggleArray('role_ids',r.id)}/><strong>{r.name}</strong><small>{r.privilege_level}</small></label>)}</div></div><div className="form-grid"><Field label="Unità organizzative"><select multiple value={data.organization_unit_ids} onChange={e=>patch({organization_unit_ids:Array.from(e.target.selectedOptions,o=>o.value)})}>{refs.organization_units.map((x:any)=><option value={x.id} key={x.id}>{x.name}</option>)}</select></Field><Field label="Finalità di trattamento"><select multiple value={data.purpose_ids} onChange={e=>patch({purpose_ids:Array.from(e.target.selectedOptions,o=>o.value)})}>{refs.purposes.map((x:any)=><option value={x.id} key={x.id}>{x.name}</option>)}</select></Field>{app.allows_temporary_grants&&<Field label="Scadenza opzionale"><input type="date" value={data.expires_at||''} onChange={e=>patch({expires_at:e.target.value||null})}/></Field>}</div><div className="form-section"><h4>Dati specifici</h4><div className="form-grid">{app.fields?.map((f:any)=><DynamicField key={f.key} field={f} answers={data.answers} onChange={(value)=>patch({answers:{...data.answers,[f.key]:value}})}/>)}</div></div></div>
}
function DynamicField({field,answers,onChange}:{field:any;answers:any;onChange:(v:any)=>void}){
  const visibility=field.visibility||{};if(visibility.field&&answers[visibility.field]!==visibility.equals)return null
  const common={required:field.required,disabled:field.read_only}
  if(field.type==='TEXTAREA')return <Field label={field.label} hint={field.help_text}><textarea {...common} value={answers[field.key]||''} onChange={e=>onChange(e.target.value)}/></Field>
  if(field.type==='SELECT')return <Field label={field.label}><select {...common} value={answers[field.key]||''} onChange={e=>onChange(e.target.value)}><option value="">Seleziona…</option>{(field.options?.values||[]).map((x:string)=><option key={x}>{x}</option>)}</select></Field>
  if(field.type==='MULTISELECT')return <Field label={field.label}><select multiple value={answers[field.key]||[]} onChange={e=>onChange(Array.from(e.target.selectedOptions,o=>o.value))}>{(field.options?.values||[]).map((x:string)=><option key={x}>{x}</option>)}</select></Field>
  if(field.type==='CHECKBOX')return <label className="checkbox-field"><input type="checkbox" checked={!!answers[field.key]} onChange={e=>onChange(e.target.checked)}/><span>{field.label}</span></label>
  if(field.type==='RADIO')return <Field label={field.label}><div className="radio-row">{(field.options?.values||[]).map((x:string)=><label key={x}><input type="radio" checked={answers[field.key]===x} onChange={()=>onChange(x)}/>{x}</label>)}</div></Field>
  return <Field label={field.label} hint={field.help_text}><input {...common} type={field.type==='DATE'?'date':field.type==='NUMBER'?'number':'text'} value={answers[field.key]||''} onChange={e=>onChange(e.target.value)}/></Field>
}

function Approvals({client,notify}:{client:ApiClient;notify:(k:'success'|'error',t:string)=>void}){
  const [rows,setRows]=useState<any[]|null>(null);const load=()=>client.get<any[]>('/api/v1/approvals').then(setRows).catch(e=>notify('error',e.message));useEffect(()=>{void load()},[client])
  const decide=async(row:any,decision:string)=>{const note=decision==='APPROVE'?'':window.prompt('Inserisci una nota obbligatoria')||'';try{await client.post(`/api/v1/approvals/${row.id}/decision`,{decision,note,expected_item_version:row.item_version});notify('success','Decisione registrata.');load()}catch(e){notify('error',(e as Error).message)}}
  return <div className="panel"><PanelTitle title="Coda di validazione" subtitle="Sono mostrate solo le richieste nel tuo ambito"/>{rows===null?<Spinner/>:!rows.length?<Empty>Nessuna validazione in attesa.</Empty>:<div className="cards">{rows.map(r=><div className="task-card" key={r.id}><div><span className="eyebrow">{r.request_number}</span><h3>{r.application_name_snapshot}</h3><p>{r.first_name} {r.last_name}</p></div><div><Status value="PENDING_APPROVAL"/><small>{human(r.approval_type)}</small></div><div className="actions"><button className="secondary" onClick={()=>decide(r,'RETURN')}>Richiedi integrazione</button><button className="danger-quiet" onClick={()=>decide(r,'REJECT')}>Rifiuta</button><button className="primary" onClick={()=>decide(r,r.approval_type==='DIGITAL_SIGNATURE'?'SIGN':'APPROVE')}>{r.approval_type==='DIGITAL_SIGNATURE'?'Firma':'Approva'}</button></div></div>)}</div>}</div>
}
function Technical({client,notify}:{client:ApiClient;notify:(k:'success'|'error',t:string)=>void}){
  const [rows,setRows]=useState<any[]|null>(null);const load=()=>client.get<any[]>('/api/v1/technical-executions').then(setRows).catch(e=>notify('error',e.message));useEffect(()=>{void load()},[client])
  const act=async(path:string,data:any={})=>{try{await client.post(path,data);notify('success','Esecuzione aggiornata.');load()}catch(e){notify('error',(e as Error).message)}}
  return <div className="panel"><PanelTitle title="Coda tecnica" subtitle="Provisioning manuale ed errori delle integrazioni"/>{rows===null?<Spinner/>:!rows.length?<Empty>Nessun intervento tecnico in attesa.</Empty>:<div className="cards">{rows.map(r=><div className="task-card" key={r.id}><div><span className="eyebrow">{r.request_number}</span><h3>{r.application_name_snapshot}</h3><p>{r.first_name} {r.last_name} · {human(r.operation_type)}</p></div><div><Status value={r.status}/><small>Tentativo {r.attempt_number}</small></div><div className="actions">{r.status==='ERROR'&&<><button className="secondary" onClick={()=>act(`/api/v1/technical-executions/${r.id}/retry`,{fallback_to_manual:false})}>Riprova</button><button className="secondary" onClick={()=>act(`/api/v1/technical-executions/${r.id}/retry`,{fallback_to_manual:true})}>Passa a manuale</button></>}{r.status==='PENDING'&&<button className="secondary" onClick={()=>act(`/api/v1/technical-executions/${r.id}/take`)}>Prendi in carico</button>}{r.execution_mode==='MANUAL'&&<button className="primary" onClick={()=>act(`/api/v1/technical-executions/${r.id}/complete`,{success:true,notes:'Esecuzione confermata dal prototipo'})}>Conferma esecuzione</button>}</div></div>)}</div>}</div>
}
function Grants({client,me,notify}:{client:ApiClient;me:Me;notify:(k:'success'|'error',t:string)=>void}){
  const [rows,setRows]=useState<any[]|null>(null);const load=()=>client.get<any[]>('/api/v1/grants').then(setRows).catch(e=>notify('error',e.message));useEffect(()=>{void load()},[client])
  const revoke=async(id:string)=>{const reason=window.prompt('Motivazione della revoca');if(!reason)return;try{await client.post(`/api/v1/grants/${id}/revocations`,{reason});notify('success','Revoca avviata.');load()}catch(e){notify('error',(e as Error).message)}}
  return <div className="panel"><PanelTitle title="Abilitazioni effettive" subtitle="Archivio distinto dalle richieste originarie"/>{rows===null?<Spinner/>:!rows.length?<Empty>Nessuna abilitazione visibile.</Empty>:<div className="table-wrap"><table><thead><tr><th>Utente</th><th>Applicativo</th><th>Ruolo</th><th>Ambito</th><th>Attivazione</th><th>Stato</th><th></th></tr></thead><tbody>{rows.map(g=><tr key={g.id}><td><strong>{g.first_name} {g.last_name}</strong><small className="cell-sub">{g.employee_number}</small></td><td>{g.application_name}</td><td>{g.role_name}</td><td>{g.organization_unit_name||'—'}<small className="cell-sub">{g.purpose_name}</small></td><td>{new Date(g.activated_at).toLocaleDateString('it-IT')}</td><td><Status value={g.status}/></td><td>{g.status==='ACTIVE'&&me.permissions.includes('access-revocation.create')&&<button className="danger-quiet" onClick={()=>revoke(g.id)}>Revoca</button>}</td></tr>)}</tbody></table></div>}</div>
}
function Applications({client,notify}:{client:ApiClient;notify:(k:'success'|'error',t:string)=>void}){
  const [apps,setApps]=useState<Application[]|null>(null),[open,setOpen]=useState(false);const load=()=>client.get<Application[]>('/api/v1/applications?include_inactive=true').then(setApps);useEffect(()=>{void load()},[client])
  const create=async(e:FormEvent<HTMLFormElement>)=>{e.preventDefault();const form=new FormData(e.currentTarget);try{await client.post('/api/v1/applications',{code:form.get('code'),name:form.get('name'),description:form.get('description'),provisioning_mode:form.get('mode'),criticality_level:'MEDIUM',requires_application_owner_validation:form.get('approval')==='on',allows_temporary_grants:true,roles:[{code:'USER',name:'Utente',privilege_level:'LOW'}],fields:[{key:'businessReason',label:'Motivazione specifica',type:'TEXTAREA',required:true}]});notify('success','Applicativo configurato e pubblicato.');setOpen(false);load()}catch(err){notify('error',(err as Error).message)}}
  const job=async(type:string)=>{try{const r:any=await client.post(`/api/v1/jobs/${type}`);notify('success',type==='terminations'?`${r.processed} cessazioni elaborate`:`${r.expired} abilitazioni scadute`)}catch(e){notify('error',(e as Error).message)}}
  return <><div className="panel"><PanelTitle title="Catalogo applicativi" subtitle="Configurazioni versionate e pubblicabili" actions={<button className="primary" onClick={()=>setOpen(true)}>＋ Nuovo applicativo</button>}/>{!apps?<Spinner/>:<div className="catalog-grid">{apps.map(a=><div className="catalog-card" key={a.id}><div><span className="app-code">{a.code}</span><Status value={a.status}/></div><h3>{a.name}</h3><p>{a.description||'Nessuna descrizione'}</p><div className="catalog-meta"><span>{human(a.provisioning_mode)}</span><span>v{a.configuration_version}</span><span>{a.field_count||0} campi</span></div></div>)}</div>}</div><div className="panel job-panel"><PanelTitle title="Processi periodici" subtitle="Avvio controllato dei job del prototipo"/><div className="actions"><button className="secondary" onClick={()=>job('terminations')}>Elabora cessazioni</button><button className="secondary" onClick={()=>job('expirations')}>Elabora scadenze</button></div></div>{open&&<div className="modal-backdrop"><form className="modal" onSubmit={create}><div className="modal-head"><h2>Nuovo applicativo</h2><button type="button" className="close" onClick={()=>setOpen(false)}>×</button></div><Field label="Codice"><input name="code" required placeholder="ES. APP"/></Field><Field label="Nome"><input name="name" required/></Field><Field label="Descrizione"><textarea name="description"/></Field><Field label="Provisioning"><select name="mode"><option value="MANUAL">Manuale</option><option value="AUTOMATIC">Automatico simulato</option><option value="MIXED">Misto</option></select></Field><label className="checkbox-field"><input type="checkbox" name="approval"/><span>Richiede approvazione responsabile applicativo</span></label><button className="primary full">Pubblica configurazione</button></form></div>}</>
}
function Audit({client}:{client:ApiClient}){const [rows,setRows]=useState<any[]|null>(null);useEffect(()=>{client.get<any[]>('/api/v1/audit').then(setRows)},[client]);return <div className="panel"><PanelTitle title="Registro di audit" subtitle="Storico append-only delle operazioni sensibili" actions={<button className="secondary" onClick={()=>client.download('/api/v1/audit/export','granthub-audit.csv')}>Esporta CSV</button>}/>{!rows?<Spinner/>:<div className="table-wrap"><table><thead><tr><th>Data</th><th>Azione</th><th>Entità</th><th>Attore</th><th>Esito</th></tr></thead><tbody>{rows.map(r=><tr key={r.id}><td>{new Date(r.occurred_at).toLocaleString('it-IT')}</td><td><strong>{human(r.action)}</strong></td><td>{r.entity_type}<small className="cell-sub mono">{r.entity_id}</small></td><td className="mono">{r.actor_id||'SYSTEM'}</td><td><Status value={r.outcome}/></td></tr>)}</tbody></table></div>}</div>}
