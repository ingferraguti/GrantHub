from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from granthub.db import connect, migrate
from granthub.repository import insert, add_request_item_role, seed_security_catalog, assign_role, add_scope

def load(conn):
    seed_security_catalog(conn)
    ou1=insert(conn,'organization_units',id='ou-alpha-root',code='ALPHA',name='Alpha HQ',company='Alpha SpA',valid_from='2026-01-01')
    ou2=insert(conn,'organization_units',id='ou-alpha-it',code='ALPHA-IT',name='Alpha IT',parent_id=ou1,company='Alpha SpA',valid_from='2026-01-01')
    ou3=insert(conn,'organization_units',id='ou-beta-root',code='BETA',name='Beta HQ',company='Beta Srl',valid_from='2026-01-01')
    emps=[]
    for i in range(1,6):
        emps.append(insert(conn,'employee_profiles',id=f'emp-{i}',source_system_id=f'SYNTH-SRC-{i}',employee_number=f'SYN{i:03}',first_name=f'Synthetic{i}',last_name='Employee',tax_code_protected=f'HASHED-SYN-{i}',corporate_username=f'syn{i}',corporate_email=f'syn{i}@example.invalid',company='Alpha SpA' if i<4 else 'Beta Srl',relationship_type='EMPLOYEE',relationship_status='ACTIVE',relationship_start_date='2026-01-01',primary_organization_unit_id=ou2 if i<4 else ou3))
    conn.execute("UPDATE employee_profiles SET manager_employee_id=? WHERE id IN (?,?)", (emps[4], emps[0], emps[1]))
    users=[insert(conn,'users',id=f'user-{i}',username=f'syn-user-{i}',email=f'user{i}@example.invalid',account_status='ACTIVE',employee_profile_id=emps[i-1],external_issuer='https://idp.example.invalid/realms/granthub',external_subject=f'syn-sub-{i}',display_name=f'Utente sintetico {i}') for i in range(1,6)]
    apps=[]
    for code,name,mode in [('ERP','ERP sintetico','MIXED'),('CRM','CRM sintetico','AUTOMATIC'),('DWH','Data Warehouse sintetico','MANUAL')]:
        app=insert(conn,'applications',id=f'app-{code.lower()}',code=code,name=name,description=f'Applicativo dimostrativo {name}',category='Business',criticality_level='HIGH' if code=='ERP' else 'MEDIUM',status='ACTIVE',provisioning_mode=mode,requires_data_owner_validation=1 if code=='ERP' else 0,requires_application_owner_validation=1 if code in {'ERP','CRM'} else 0,requires_digital_signature=1 if code=='DWH' else 0,allows_temporary_grants=1,integration_key='SIM_SUCCESS' if mode!='MANUAL' else None)
        apps.append(app)
        for r in ['READ','ADMIN']:
            insert(conn,'application_roles',id=f'role-{code.lower()}-{r.lower()}',application_id=app,code=r,name=f'{name} {r}',privilege_level='HIGH' if r=='ADMIN' else 'LOW')
        insert(conn,'application_privacy_profiles',id=f'privacy-{code.lower()}-v1',application_id=app,configuration_version=1,processes_personal_data=1,data_subject_categories_json=['Clienti','Dipendenti'] if code!='DWH' else ['Dipendenti','Referenti clienti'],personal_data_categories_json=['Dati identificativi','Dati di contatto','Dati operativi'],special_category_data=0,criminal_offence_data=0,recipient_categories_json=['Personale autorizzato','Fornitori IT'],hosting_locations_json=['Italia'],transfers_outside_eea=0,transfer_countries_json=[],retention_policy='Conservazione secondo finalitÃ  e obblighi aziendali; verifica annuale.',security_measures_json=['Controllo accessi RBAC','Cifratura in transito','Logging e audit','Backup'],supplier_name='Fornitore sintetico',supplier_role='PROCESSOR',article_28_agreement_reference='DPA-SYN-2026',privacy_contact='privacy@example.invalid',last_assessment_at='2026-08-01')
    insert(conn,'application_form_fields',id='field-erp-reason',application_id=apps[0],field_key='businessReason',label='Motivazione operativa',field_type='TEXTAREA',is_required=1,validation_rules_json='{"maxLength":500}')
    insert(conn,'application_form_fields',id='field-erp-admin-note',application_id=apps[0],field_key='adminNote',label='Motivazione profilo amministrativo',field_type='TEXTAREA',is_required=1,visibility_rules_json='{"field":"highPrivilege","equals":true}')
    insert(conn,'application_form_fields',id='field-erp-high',application_id=apps[0],field_key='highPrivilege',label='Richiesta privilegi elevati',field_type='CHECKBOX')
    insert(conn,'application_form_fields',id='field-crm-region',application_id=apps[1],field_key='region',label='Regione commerciale',field_type='SELECT',is_required=1,options_json='{"values":["Italia Nord","Italia Centro","Italia Sud"]}')
    insert(conn,'application_form_fields',id='field-dwh-purpose',application_id=apps[2],field_key='reportPurpose',label='Finalità della reportistica',field_type='TEXTAREA',is_required=1)
    p1=insert(conn,'data_processing_purposes',id='purpose-ops',code='OPS',name='Operations',status='ACTIVE',valid_from='2026-01-01')
    insert(conn,'data_processing_purposes',id='purpose-report',code='REPORT',name='Reporting',status='ACTIVE',valid_from='2026-01-01')
    draft=insert(conn,'access_requests',id='req-draft',request_number='GRH-2026-0001',request_type='GRANT',requester_user_id=users[0],target_employee_id=emps[0],status='DRAFT',origin_channel='MANUAL',drafted_at='2026-07-10T00:00:00Z')
    sub=insert(conn,'access_requests',id='req-submitted',request_number='GRH-2026-0002',request_type='GRANT',requester_user_id=users[1],target_employee_id=emps[2],status='SUBMITTED',origin_channel='MANUAL',drafted_at='2026-07-10T00:00:00Z',submitted_at='2026-07-10T01:00:00Z')
    item1=insert(conn,'access_request_items',id='item-sub-erp',request_id=sub,application_id=apps[0],status='PENDING_APPROVAL',valid_from='2026-07-10',application_configuration_version=1,application_code_snapshot='ERP',application_name_snapshot='Synthetic ERP',planned_execution_mode='MIXED')
    item2=insert(conn,'access_request_items',id='item-sub-crm',request_id=sub,application_id=apps[1],status='PENDING_TECHNICAL_EXECUTION',valid_from='2026-07-10',application_configuration_version=1,application_code_snapshot='CRM',application_name_snapshot='Synthetic CRM',planned_execution_mode='AUTOMATIC')
    add_request_item_role(conn,item1,'role-erp-read'); add_request_item_role(conn,item1,'role-erp-admin'); add_request_item_role(conn,item2,'role-crm-read')
    grant=insert(conn,'access_grants',id='grant-active',employee_profile_id=emps[2],application_id=apps[0],role_id='role-erp-read',organization_unit_id=ou2,purpose_id=p1,originating_item_id=item1,status='ACTIVE',activated_at='2026-07-10',provisioning_mode='MIXED',external_account_id='synthetic-ext-001')
    rev_req=insert(conn,'access_requests',id='req-revoke',request_number='GRH-2026-0003',request_type='REVOKE',requester_user_id=users[4],target_employee_id=emps[2],status='SUBMITTED',origin_channel='MANUAL',submitted_at='2026-07-10T02:00:00Z')
    rev_item=insert(conn,'access_request_items',id='item-revoke-erp',request_id=rev_req,application_id=apps[0],status='REVOCATION_PENDING',valid_from='2026-07-10',application_configuration_version=1,application_code_snapshot='ERP',application_name_snapshot='Synthetic ERP',planned_execution_mode='MIXED')
    insert(conn,'access_revocations',id='rev-pending',access_grant_id=grant,revocation_item_id=rev_item,reason='Synthetic role change',origin='CHANGE_ROLE',status='PENDING',requested_at='2026-07-10')
    # Security/RBAC synthetic assignments.
    a_req=assign_role(conn,users[0],'REQUESTER',reason='development seed'); add_scope(conn,a_req,'SELF')
    a_mgr=assign_role(conn,users[1],'APPLICATION_MANAGER',reason='development seed'); add_scope(conn,a_mgr,'APPLICATION',entity_id=apps[0]); add_scope(conn,a_mgr,'APPLICATION',entity_id=apps[1])
    a_tech=assign_role(conn,users[2],'APPLICATION_TECHNICIAN',reason='development seed'); add_scope(conn,a_tech,'APPLICATION',entity_id=apps[0]); add_scope(conn,a_tech,'APPLICATION',entity_id=apps[1]); add_scope(conn,a_tech,'APPLICATION',entity_id=apps[2])
    a_privacy=assign_role(conn,users[3],'DATA_PROCESSING_MANAGER',reason='development seed'); add_scope(conn,a_privacy,'DATA_PROCESSING_PURPOSE',entity_id=p1)
    a_line=assign_role(conn,users[4],'LINE_MANAGER',reason='development seed'); add_scope(conn,a_line,'ORGANIZATION_UNIT',entity_id=ou2,include_descendants=True); add_scope(conn,a_line,'SUBORDINATES')
    func=insert(conn,'users',id='user-functional-admin',username='functional.admin',email='functional.admin@example.invalid',account_status='ACTIVE',external_issuer='https://idp.example.invalid/realms/granthub',external_subject='functional-admin')
    aud=insert(conn,'users',id='user-auditor',username='auditor',email='auditor@example.invalid',account_status='ACTIVE',external_issuer='https://idp.example.invalid/realms/granthub',external_subject='auditor')
    susp=insert(conn,'users',id='user-suspended',username='suspended',email='suspended@example.invalid',account_status='SUSPENDED',external_issuer='https://idp.example.invalid/realms/granthub',external_subject='suspended')
    af=assign_role(conn,func,'FUNCTIONAL_ADMIN',reason='development seed'); add_scope(conn,af,'GLOBAL')
    aa=assign_role(conn,aud,'AUDITOR',reason='development seed'); add_scope(conn,aa,'GLOBAL')
    tech_admin=insert(conn,'users',id='user-technical-admin',username='technical.admin',email='technical.admin@example.invalid',account_status='ACTIVE',external_issuer='https://idp.example.invalid/realms/granthub',external_subject='technical-admin',display_name='Amministratore tecnico sintetico')
    at=assign_role(conn,tech_admin,'TECHNICAL_ADMIN',reason='development seed'); add_scope(conn,at,'GLOBAL')
    processing=insert(conn,'data_processings',id='processing-customer-ops',code='CUSTOMER_OPS',name='Gestione operativa clienti',description='Trattamento operativo sintetico dei dati cliente tramite ERP e CRM. Oggetto autorizzativo, non registro GDPR completo.',operational_owner_user_id=users[3],status='ACTIVE')
    insert(conn,'data_processing_delegates',id='processing-customer-ops-delegate',data_processing_id=processing,user_id=users[1],delegation_note='Delega autorizzativa sintetica',valid_from='2026-01-01')
    insert(conn,'data_processing_applications',id='processing-customer-ops-erp',data_processing_id=processing,application_id=apps[0],display_order=0)
    insert(conn,'data_processing_applications',id='processing-customer-ops-crm',data_processing_id=processing,application_id=apps[1],display_order=1)
    processing_role=insert(conn,'data_processing_roles',id='processing-role-operator',data_processing_id=processing,code='OPERATOR',name='Operatore trattamento',description='Accesso operativo minimo agli applicativi del trattamento')
    insert(conn,'data_processing_role_application_roles',data_processing_role_id=processing_role,application_id=apps[0],application_role_id='role-erp-read')
    insert(conn,'data_processing_role_application_roles',data_processing_role_id=processing_role,application_id=apps[1],application_role_id='role-crm-read')
    app_group=insert(conn,'application_groups',id='group-customer-platforms',code='CUSTOMER_PLATFORMS',name='Piattaforme clienti',description='Gruppo GrantHub autonomo per ERP e CRM.',owner_user_id=users[1])
    insert(conn,'application_group_members',id='group-customer-platforms-erp',application_group_id=app_group,application_id=apps[0],display_order=0)
    insert(conn,'application_group_members',id='group-customer-platforms-crm',application_group_id=app_group,application_id=apps[1],display_order=1)
    access_profile=insert(conn,'access_profiles',id='profile-customer-operator',application_group_id=app_group,code='OPERATOR',name='Operatore clienti',description='Profilo abilitativo GrantHub richiedibile anche senza Conformia.')
    insert(conn,'access_profile_application_roles',id='profile-customer-operator-erp-read',access_profile_id=access_profile,application_id=apps[0],application_role_id='role-erp-read')
    insert(conn,'access_profile_application_roles',id='profile-customer-operator-crm-read',access_profile_id=access_profile,application_id=apps[1],application_role_id='role-crm-read')
    insert(conn,'data_processing_access_profiles',id='processing-customer-operator-profile',data_processing_id=processing,access_profile_id=access_profile,display_order=0)
    register=insert(conn,'processing_register_records',id='register-customer-ops',data_processing_id=processing,record_number='ROPA-2026-0001',record_role='CONTROLLER',status='PUBLISHED',controller_name='Alpha SpA',controller_contact='privacy@example.invalid',joint_controllers_json=[],purposes_json=['Gestione operativa dei rapporti con i clienti'],legal_bases_json=['Esecuzione del contratto','Obbligo legale'],data_subject_categories_json=['Clienti','Referenti dei clienti'],personal_data_categories_json=['Dati identificativi','Dati di contatto','Dati contrattuali e operativi'],special_category_conditions_json=[],recipient_categories_json=['Personale autorizzato','Fornitori IT nominati responsabili'],third_country_transfers_json=[],erasure_time_limits='Durata del rapporto contrattuale e successivi termini di legge.',security_measures_json=['Controllo accessi RBAC','Cifratura in transito','Logging e audit','Backup'],processing_categories_json=['Raccolta','Consultazione','Modifica','Conservazione'],dpia_required=0,dpia_status='NOT_REQUIRED',risk_level='MEDIUM',version=1,first_created_at='2026-08-01',last_updated_at='2026-08-01',last_reviewed_at='2026-08-01',next_review_at='2027-08-01',published_at='2026-08-01')
    insert(conn,'processing_register_versions',processing_register_record_id=register,version=1,snapshot_json={'record_number':'ROPA-2026-0001','status':'PUBLISHED'},changed_by_user_id=func,change_reason='Prima istituzione sintetica',created_at='2026-08-01')
    system=insert(conn,'users',id='user-system',username='system',email='system@example.invalid',account_status='ACTIVE',is_interactive_login_allowed=0,external_issuer='https://idp.example.invalid/realms/granthub',external_subject='system',display_name='Sistema GrantHub')
    assign_role(conn,system,'SYSTEM',reason='development seed')
    conn.commit()

if __name__ == '__main__':
    import sys
    conn=connect(sys.argv[1] if len(sys.argv)>1 else 'granthub_dev.sqlite3'); migrate(conn); load(conn); print('Synthetic development data loaded.')
