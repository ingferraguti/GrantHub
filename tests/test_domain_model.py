import pytest, sqlite3
from granthub.db import connect, migrate
from granthub.repository import insert, add_request_item_role, submit_request, update_audit_log

@pytest.fixture
def conn():
    c=connect(); migrate(c); return c

@pytest.fixture
def base(conn):
    emp=insert(conn,'employee_profiles',source_system_id='SRC1',employee_number='E1',first_name='Ada',last_name='Synthetic',company='Alpha',relationship_type='EMPLOYEE',relationship_status='ACTIVE',relationship_start_date='2026-01-01')
    user=insert(conn,'users',username='ada.synthetic',email='ada@example.invalid',account_status='ACTIVE',employee_profile_id=emp)
    app1=insert(conn,'applications',code='APP1',name='App One',criticality_level='MEDIUM',status='ACTIVE',provisioning_mode='MIXED')
    app2=insert(conn,'applications',code='APP2',name='App Two',criticality_level='LOW',status='ACTIVE',provisioning_mode='MANUAL')
    r1=insert(conn,'application_roles',application_id=app1,code='READ',name='Reader')
    r2=insert(conn,'application_roles',application_id=app1,code='ADMIN',name='Admin')
    r3=insert(conn,'application_roles',application_id=app2,code='READ',name='Reader')
    ou=insert(conn,'organization_units',code='OU1',name='Unit',company='Alpha',valid_from='2026-01-01')
    pur=insert(conn,'data_processing_purposes',code='PUR1',name='Purpose',status='ACTIVE',valid_from='2026-01-01')
    req=insert(conn,'access_requests',request_number='GRH-1',request_type='GRANT',requester_user_id=user,target_employee_id=emp,status='DRAFT',origin_channel='MANUAL')
    return locals()

def item(conn, b, appkey='app1'):
    app=b[appkey]; code='APP1' if appkey=='app1' else 'APP2'
    return insert(conn,'access_request_items',request_id=b['req'],application_id=app,status='DRAFT',valid_from='2026-07-10',application_configuration_version=1,application_code_snapshot=code,application_name_snapshot=code,planned_execution_mode='MIXED' if appkey=='app1' else 'MANUAL')

def test_create_entities_and_multi_app_request(conn, base):
    i1=item(conn,base,'app1'); i2=item(conn,base,'app2')
    assert conn.execute('select count(*) from access_request_items where request_id=?',(base['req'],)).fetchone()[0] == 2

def test_multiple_roles_and_role_application_invariant(conn, base):
    i=item(conn,base); add_request_item_role(conn,i,base['r1']); add_request_item_role(conn,i,base['r2'])
    assert conn.execute('select count(*) from access_request_item_roles where item_id=?',(i,)).fetchone()[0] == 2
    with pytest.raises(ValueError): add_request_item_role(conn,i,base['r3'])

def test_date_validation(conn, base):
    with pytest.raises(sqlite3.IntegrityError):
        insert(conn,'access_request_items',request_id=base['req'],application_id=base['app1'],status='DRAFT',valid_from='2026-07-10',expires_at='2026-07-09',application_configuration_version=1,application_code_snapshot='APP1',application_name_snapshot='App One',planned_execution_mode='MIXED')

def test_submission_snapshot_survives_form_change(conn, base):
    i=item(conn,base)
    field=insert(conn,'application_form_fields',application_id=base['app1'],field_key='reason',label='Reason',field_type='TEXT',configuration_version=1)
    insert(conn,'application_form_submissions',item_id=i,schema_version=1,schema_snapshot_json={'fields':[{'key':'reason','label':'Reason'}]},answers_json={'reason':'Need access'},searchable_attributes_json={'reason':'Need access'})
    conn.execute('update application_form_fields set label=? where id=?',('Updated Reason',field))
    snap=conn.execute('select schema_snapshot_json from application_form_submissions where item_id=?',(i,)).fetchone()[0]
    assert '"label": "Reason"' in snap and 'Updated' not in snap

def test_access_grant_duplicate_active_prevented_and_revocation(conn, base):
    i=item(conn,base); add_request_item_role(conn,i,base['r1'])
    g=insert(conn,'access_grants',employee_profile_id=base['emp'],application_id=base['app1'],role_id=base['r1'],organization_unit_id=base['ou'],purpose_id=base['pur'],originating_item_id=i,status='ACTIVE',activated_at='2026-07-10',provisioning_mode='MIXED')
    with pytest.raises(sqlite3.IntegrityError):
        insert(conn,'access_grants',employee_profile_id=base['emp'],application_id=base['app1'],role_id=base['r1'],organization_unit_id=base['ou'],purpose_id=base['pur'],originating_item_id=i,status='ACTIVE',activated_at='2026-07-10',provisioning_mode='MIXED')
    rev=insert(conn,'access_revocations',access_grant_id=g,revocation_item_id=i,reason='Synthetic',origin='MANUAL',status='PENDING',requested_at='2026-07-10')
    assert rev

def test_audit_append_only_repository_and_db(conn, base):
    a=insert(conn,'audit_logs',actor_id=base['user'],actor_type='USER',action='CREATE',entity_type='AccessRequest',entity_id=base['req'],outcome='SUCCESS',audit_kind='FUNCTIONAL',metadata_json={})
    with pytest.raises(PermissionError): update_audit_log(conn,a,action='CHANGE')
    with pytest.raises(sqlite3.IntegrityError): conn.execute('update audit_logs set action=? where id=?',('CHANGE',a))

def test_submitted_request_requires_item(conn, base):
    with pytest.raises(ValueError): submit_request(conn,base['req'])
    item(conn,base); submit_request(conn,base['req'])
    assert conn.execute('select status from access_requests where id=?',(base['req'],)).fetchone()[0] == 'SUBMITTED'

def test_migrations_on_empty_database():
    c=connect(); migrate(c)
    assert c.execute("select name from sqlite_master where type='table' and name='access_requests'").fetchone()
