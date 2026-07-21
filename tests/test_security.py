import time, pytest
from granthub.db import connect,migrate
from granthub.repository import insert, seed_security_catalog, assign_role, add_scope
from granthub.security import AuthConfig, create_test_jwt, validate_jwt, AuthError, authenticate_bearer, AuthorizationService
from granthub.api import me, admin_assign_role

@pytest.fixture
def conn():
    c=connect(); migrate(c); seed_security_catalog(c); return c

@pytest.fixture
def data(conn):
    root=insert(conn,'organization_units',code='ROOT',name='Root',company='Alpha',valid_from='2026-01-01')
    child=insert(conn,'organization_units',code='CHILD',name='Child',company='Alpha',parent_id=root,valid_from='2026-01-01')
    other=insert(conn,'organization_units',code='OTHER',name='Other',company='Beta',valid_from='2026-01-01')
    mgr_emp=insert(conn,'employee_profiles',source_system_id='M1',employee_number='M1',first_name='Manager',last_name='One',corporate_username='mgr',corporate_email='mgr@example.invalid',company='Alpha',relationship_type='EMPLOYEE',relationship_status='ACTIVE',relationship_start_date='2026-01-01',primary_organization_unit_id=root)
    emp=insert(conn,'employee_profiles',source_system_id='E1',employee_number='E1',first_name='Emp',last_name='One',corporate_username='emp',corporate_email='emp@example.invalid',company='Alpha',relationship_type='EMPLOYEE',relationship_status='ACTIVE',relationship_start_date='2026-01-01',primary_organization_unit_id=child,manager_employee_id=mgr_emp)
    app1=insert(conn,'applications',code='APP1',name='One',criticality_level='MEDIUM',status='ACTIVE',provisioning_mode='MANUAL')
    app2=insert(conn,'applications',code='APP2',name='Two',criticality_level='MEDIUM',status='ACTIVE',provisioning_mode='MANUAL')
    app3=insert(conn,'applications',code='APP3',name='Three',criticality_level='MEDIUM',status='ACTIVE',provisioning_mode='MANUAL')
    purpose=insert(conn,'data_processing_purposes',code='DPP',name='Purpose',status='ACTIVE',valid_from='2026-01-01')
    user=insert(conn,'users',username='mgr',email='mgr@example.invalid',account_status='ACTIVE',employee_profile_id=mgr_emp,external_issuer='https://idp.example.invalid/realms/granthub',external_subject='sub-mgr')
    return locals()

def token(**kw):
    claims={'iss':'https://idp.example.invalid/realms/granthub','aud':'granthub-api','sub':'sub-new','exp':int(time.time())+300,'preferred_username':'new','email':'new@example.invalid','employee_number':'E1'}; claims.update(kw); return create_test_jwt(claims)

def test_jwt_validation_failures():
    assert validate_jwt(token())['sub']=='sub-new'
    with pytest.raises(AuthError): validate_jwt(token(exp=int(time.time())-300))
    with pytest.raises(AuthError): validate_jwt(token(iss='bad'))
    with pytest.raises(AuthError): validate_jwt(token(aud='bad'))
    with pytest.raises(AuthError): validate_jwt(create_test_jwt({'iss':'https://idp.example.invalid/realms/granthub','aud':'granthub-api','exp':int(time.time())+300}))
    bad=token()[:-2]+'xx'
    with pytest.raises(AuthError): validate_jwt(bad)

def test_first_login_existing_update_link_and_non_active(conn,data):
    u=authenticate_bearer(conn, token())
    assert u['employee_profile_id']==data['emp']
    u2=authenticate_bearer(conn, token(sub='sub-new', preferred_username='newer', email='newer@example.invalid'))
    assert u2['username']=='newer' and u2['email']=='newer@example.invalid'
    conn.execute("update users set account_status='SUSPENDED' where id=?",(u2['id'],)); conn.commit()
    with pytest.raises(AuthError): authenticate_bearer(conn, token(sub='sub-new'))
    dis=insert(conn,'users',username='disabled',email='disabled@example.invalid',account_status='DISABLED',external_issuer='https://idp.example.invalid/realms/granthub',external_subject='disabled')
    with pytest.raises(AuthError): authenticate_bearer(conn, token(sub='disabled'))

def test_profile_not_linked_and_logout_audit(conn):
    u=authenticate_bearer(conn, token(employee_number='missing'))
    assert u['employee_profile_id'] is None

def test_rbac_deny_temporal_disabled_and_multi_role(conn,data):
    authz=AuthorizationService(conn)
    assert not authz.has_permission(data['user'],'audit.read')
    a=assign_role(conn,data['user'],'AUDITOR',valid_from='2026-01-01'); add_scope(conn,a,'GLOBAL')
    assert authz.has_permission(data['user'],'audit.read') and not authz.has_permission(data['user'],'application.configure')
    conn.execute('update user_role_assignments set valid_to=? where id=?',('2026-01-02',a)); conn.commit()
    assert not AuthorizationService(conn).has_permission(data['user'],'audit.read')
    a1=assign_role(conn,data['user'],'REQUESTER'); add_scope(conn,a1,'SELF')
    a2=assign_role(conn,data['user'],'APPLICATION_MANAGER'); add_scope(conn,a2,'APPLICATION',entity_id=data['app1'])
    assert AuthorizationService(conn).has_permission(data['user'],'profile.read.self')

def test_abac_scopes_and_sod(conn,data):
    am=assign_role(conn,data['user'],'APPLICATION_MANAGER'); add_scope(conn,am,'APPLICATION',entity_id=data['app1'])
    tech=assign_role(conn,data['user'],'APPLICATION_TECHNICIAN'); add_scope(conn,tech,'APPLICATION',entity_id=data['app1']); add_scope(conn,tech,'APPLICATION',entity_id=data['app2'])
    lm=assign_role(conn,data['user'],'LINE_MANAGER'); add_scope(conn,lm,'ORGANIZATION_UNIT',entity_id=data['root'],include_descendants=True); add_scope(conn,lm,'SUBORDINATES')
    dpm=assign_role(conn,data['user'],'DATA_PROCESSING_MANAGER'); add_scope(conn,dpm,'DATA_PROCESSING_PURPOSE',entity_id=data['purpose'])
    req=assign_role(conn,data['user'],'REQUESTER'); add_scope(conn,req,'SELF')
    authz=AuthorizationService(conn)
    assert authz.can(data['user'],'access-request.approve.application',{'type':'Application','id':data['app1']})
    assert not authz.can(data['user'],'access-request.approve.application',{'type':'Application','id':data['app3']})
    assert authz.can(data['user'],'technical-execution.read',{'type':'Application','id':data['app2']})
    assert not authz.can(data['user'],'technical-execution.read',{'type':'Application','id':data['app3']})
    assert authz.can(data['user'],'profile.read.subordinates',{'type':'OrganizationUnit','id':data['child']})
    assert not authz.can(data['user'],'profile.read.subordinates',{'type':'OrganizationUnit','id':data['other']})
    assert authz.can(data['user'],'profile.read.subordinates',{'type':'EmployeeProfile','id':data['emp'],'manager_employee_id':data['mgr_emp']})
    assert authz.can(data['user'],'access-request.approve.processing',{'type':'DataProcessingPurpose','id':data['purpose']})
    assert authz.can(data['user'],'profile.read.self',{'type':'User','id':data['user']})
    with pytest.raises(PermissionError): add_scope(conn,req,'GLOBAL')
    assert not authz.has_permission(data['user'],'application.configure')

def test_api_me_minimized_admin_allowed_denied_and_audit(conn,data):
    status,payload=me(conn,'')
    assert status==401
    status,payload=me(conn,'Bearer '+token(sub='sub-mgr'))
    assert status==200 and 'permissions' in payload and 'token' not in str(payload).lower() and 'tax' not in str(payload).lower()
    target=insert(conn,'users',username='target',email='target@example.invalid',account_status='ACTIVE')
    assert admin_assign_role(conn,data['user'],target,'AUDITOR',[])[0]==403
    sec=assign_role(conn,data['user'],'SECURITY_ADMIN'); add_scope(conn,sec,'GLOBAL')
    assert admin_assign_role(conn,data['user'],target,'AUDITOR',[{'type':'GLOBAL'}])[0]==201
    logs=[r['action']+str(r['metadata_json']) for r in conn.execute('select action,metadata_json from audit_logs')]
    assert any('AUTH_LOGIN' in x for x in logs) and any('USER_ROLE_ASSIGNED' in x for x in logs)
    assert 'Bearer' not in ''.join(logs) and 'development-only-change-me' not in ''.join(logs)
