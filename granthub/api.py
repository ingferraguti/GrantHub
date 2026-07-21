from __future__ import annotations
from granthub.security import AuthorizationService, authenticate_bearer, AuthError, audit
from granthub.repository import assign_role, add_scope

def _safe_user(conn,user,authz):
    emp=conn.execute('select * from employee_profiles where id=?',(user['employee_profile_id'],)).fetchone() if user['employee_profile_id'] else None
    roles=[r['role_code'] for r in authz._active_assignments(user['id'])]
    scopes=[{'type':s['scope_type'],'entityId':s['entity_id'],'includeDescendants':bool(s['include_descendants']),'role':s['role_code']} for s in authz.scopes(user['id'])]
    return {'id':user['id'],'username':user['username'],'displayName':user['display_name'],'email':user['email'],'accountStatus':user['account_status'],'employeeProfileId':user['employee_profile_id'],'employeeNumber':emp['employee_number'] if emp else None,'company':emp['company'] if emp else None,'primaryOrganizationUnitId':emp['primary_organization_unit_id'] if emp else None,'roles':roles,'permissions':authz.permissions(user['id']),'scopes':scopes}

def me(conn, authorization_header: str):
    if not authorization_header or not authorization_header.startswith('Bearer '): return 401, {'code':'UNAUTHORIZED','message':'Identità richiesta.'}
    try: user=authenticate_bearer(conn,authorization_header[7:])
    except AuthError: return 401, {'code':'UNAUTHORIZED','message':'Identità non valida.'}
    return 200, _safe_user(conn,user,AuthorizationService(conn))

def me_permissions(conn, user_id: str): return {'permissions':AuthorizationService(conn).permissions(user_id)}
def me_scopes(conn, user_id: str): return {'scopes':_safe_user(conn,conn.execute('select * from users where id=?',(user_id,)).fetchone(),AuthorizationService(conn))['scopes']}

def admin_assign_role(conn, actor_user_id: str, target_user_id: str, role_code: str, scopes: list[dict]):
    authz=AuthorizationService(conn)
    if not authz.can(actor_user_id,'user-role.manage'):
        return 403, {'code':'ACCESS_DENIED','message':'Non sei autorizzato a eseguire questa operazione.'}
    a=assign_role(conn,target_user_id,role_code,assigned_by_user_id=actor_user_id,reason='admin endpoint')
    audit(conn,'USER_ROLE_ASSIGNED','SUCCESS',actor_id=actor_user_id,entity_type='UserRoleAssignment',entity_id=a)
    for s in scopes:
        sid=add_scope(conn,a,s['type'],entity_id=s.get('entityId'),include_descendants=s.get('includeDescendants',False))
        audit(conn,'AUTHORIZATION_SCOPE_CHANGED','SUCCESS',actor_id=actor_user_id,entity_type='AuthorizationScope',entity_id=sid)
    conn.commit(); return 201, {'assignmentId':a}
