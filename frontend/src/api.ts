export type Identity = { id: string; username: string; display_name?: string; email: string; roles?: string }
export type Me = Identity & { employee_profile_id?: string; permissions: string[]; scopes: Array<{type:string;entity_id?:string;role:string}> }
export type ProductModules = {
  modules:Array<{id:'grants'|'conformia';name:string;description:string;enabled:boolean}>;
  integration:{native:boolean;description?:string}
}
export type Application = {
  id:string; code:string; name:string; description?:string; status:string; provisioning_mode:string; criticality_level:string;
  configuration_version:number; requires_data_owner_validation:boolean; requires_application_owner_validation:boolean;
  requires_digital_signature:boolean; allows_temporary_grants:boolean; roles?:Array<Record<string,unknown>>;
  fields?:Array<Record<string,unknown>>; workflow?:Record<string,unknown>; field_count?:number; role_count?:number;
  privacy_profile_complete?:boolean; privacy?:ApplicationPrivacy
}
export type ApplicationPrivacy = {
  processes_personal_data:boolean; data_subject_categories:string[]; personal_data_categories:string[];
  special_category_data:boolean; criminal_offence_data:boolean; recipient_categories:string[];
  hosting_locations:string[]; transfers_outside_eea:boolean; transfer_countries:string[];
  transfer_safeguards?:string; retention_policy?:string; security_measures:string[];
  supplier_name?:string; supplier_role?:string; article_28_agreement_reference?:string; privacy_contact?:string
}
export type AccessProfile = {
  id:string;application_group_id:string;code:string;name:string;description?:string;status:string;configuration_version:number;
  group_code?:string;group_name?:string;
  application_roles:Array<{application_id:string;application_code:string;application_name:string;application_role_id:string;application_role_code:string;application_role_name:string}>
}
export type ApplicationGroup = {
  id:string;code:string;name:string;description?:string;status:string;configuration_version:number;owner_user_id?:string;owner_name?:string;
  application_count?:number;profile_count?:number;applications?:Array<{id:string;code:string;name:string;provisioning_mode:string}>;profiles?:AccessProfile[]
}
export type DataProcessing = {
  id:string;code:string;name:string;description:string;status:string;configuration_version:number;
  operational_owner_user_id:string;operational_owner_name?:string;application_count?:number;role_count?:number;
  delegates?:Array<{user_id:string;display_name:string}>;
  applications?:Array<{id:string;code:string;name:string;provisioning_mode:string}>;
  roles?:Array<{id:string;code:string;name:string;description?:string;application_roles:Array<Record<string,string>>}>;
  access_profiles?:AccessProfile[];profile_count?:number;
  register?:Pick<ProcessingRegister,'id'|'record_number'|'status'|'version'|'last_updated_at'|'next_review_at'>;
  register_id?:string;register_status?:string;register_number?:string
}
export type ProcessingRegister = {
  id:string;data_processing_id:string;record_number:string;record_role:string;status:string;version:number;
  processing_code:string;processing_name:string;description?:string;operational_owner_name:string;application_count?:number;completeness?:number;
  controller_name:string;controller_contact:string;joint_controllers:string[];representative_contact?:string;dpo_contact?:string;
  purposes:string[];legal_bases:string[];data_subject_categories:string[];personal_data_categories:string[];
  special_category_conditions:string[];recipient_categories:string[];third_country_transfers:string[];
  erasure_time_limits:string;security_measures:string[];processing_categories:string[];dpia_required:boolean;
  dpia_status:string;dpia_reference?:string;risk_level:string;notes?:string;first_created_at:string;last_updated_at:string;
  last_reviewed_at?:string;next_review_at?:string;applications?:Array<Application & {privacy?:ApplicationPrivacy}>;
  versions?:Array<{version:number;change_reason:string;changed_by_user_id:string;created_at:string}>
}

const API = import.meta.env.VITE_API_URL || ''

export class ApiError extends Error {
  constructor(public status:number, public code:string, message:string) { super(message) }
}

export class ApiClient {
  constructor(public userId:string) {}
  async request<T>(path:string, options:RequestInit={}):Promise<T> {
    const headers=new Headers(options.headers)
    headers.set('Content-Type','application/json')
    headers.set('X-GrantHub-User',this.userId)
    const response = await fetch(`${API}${path}`, {
      ...options,
      headers
    })
    if (!response.ok) {
      const payload = await response.json().catch(()=>({message:`Errore HTTP ${response.status}`}))
      throw new ApiError(response.status, payload.code || payload.detail?.code || 'ERROR', payload.message || payload.detail?.message || 'Operazione non riuscita')
    }
    if (response.status===204) return undefined as T
    return response.json()
  }
  get<T>(path:string){return this.request<T>(path)}
  post<T>(path:string,data:unknown={}){return this.request<T>(path,{method:'POST',body:JSON.stringify(data)})}
  put<T>(path:string,data:unknown){return this.request<T>(path,{method:'PUT',body:JSON.stringify(data)})}
  async download(path:string,filename:string){
    const response=await fetch(`${API}${path}`,{headers:{'X-GrantHub-User':this.userId}})
    if(!response.ok)throw new ApiError(response.status,'DOWNLOAD_ERROR','Download non riuscito')
    const url=URL.createObjectURL(await response.blob());const link=document.createElement('a');link.href=url;link.download=filename;link.click();URL.revokeObjectURL(url)
  }
}

export async function devIdentities():Promise<Identity[]> {
  const response=await fetch(`${API}/api/v1/dev/identities`)
  if(!response.ok) throw new Error('Impossibile caricare le identità dimostrative')
  return response.json()
}

export async function productModules():Promise<ProductModules> {
  const response=await fetch(`${API}/api/v1/modules`)
  if(!response.ok) throw new Error('Impossibile caricare la configurazione dei moduli')
  return response.json()
}
