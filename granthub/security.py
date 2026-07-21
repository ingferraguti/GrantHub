from __future__ import annotations
import base64, hashlib, hmac, json, os, time
from dataclasses import dataclass
from typing import Any
from granthub.repository import insert

ACTIVE='ACTIVE'
ADMIN_GLOBAL_ROLES={'FUNCTIONAL_ADMIN','TECHNICAL_ADMIN','AUDITOR','SECURITY_ADMIN','SYSTEM'}

@dataclass(frozen=True)
class AuthConfig:
    issuer: str = os.getenv('GRANTHUB_OIDC_ISSUER','https://idp.example.invalid/realms/granthub')
    audience: str = os.getenv('GRANTHUB_OIDC_AUDIENCE','granthub-api')
    username_claim: str = os.getenv('GRANTHUB_OIDC_USERNAME_CLAIM','preferred_username')
    email_claim: str = os.getenv('GRANTHUB_OIDC_EMAIL_CLAIM','email')
    employee_claim: str = os.getenv('GRANTHUB_OIDC_EMPLOYEE_ID_CLAIM','employee_number')
    clock_skew_seconds: int = int(os.getenv('GRANTHUB_CLOCK_SKEW_SECONDS','60'))
    allow_auto_provision: bool = os.getenv('GRANTHUB_ALLOW_AUTO_PROVISION','true').lower() == 'true'
    allow_limited_without_profile: bool = os.getenv('GRANTHUB_ALLOW_LIMITED_ACCOUNT_WITHOUT_PROFILE','true').lower() == 'true'
    jwt_hs256_secret: str = os.getenv('GRANTHUB_JWT_HS256_SECRET','development-only-change-me')

class AuthError(Exception): pass
class AuthorizationError(Exception): pass

def _b64url(data: bytes) -> str: return base64.urlsafe_b64encode(data).rstrip(b'=').decode()
def _unb64(s: str) -> bytes: return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))

def create_test_jwt(claims: dict[str, Any], secret: str='development-only-change-me') -> str:
    header={'typ':'JWT','alg':'HS256'}
    parts=[_b64url(json.dumps(header,separators=(',',':')).encode()), _b64url(json.dumps(claims,separators=(',',':')).encode())]
    sig=hmac.new(secret.encode(), '.'.join(parts).encode(), hashlib.sha256).digest()
    return '.'.join(parts+[ _b64url(sig) ])

def validate_jwt(token: str, cfg: AuthConfig=AuthConfig()) -> dict[str, Any]:
    try: h,p,s=token.split('.')
    except ValueError as e: raise AuthError('invalid token format') from e
    header=json.loads(_unb64(h)); claims=json.loads(_unb64(p))
    if header.get('alg') != 'HS256' or header.get('typ') != 'JWT': raise AuthError('unsupported token')
    expected=_b64url(hmac.new(cfg.jwt_hs256_secret.encode(), f'{h}.{p}'.encode(), hashlib.sha256).digest())
    if not hmac.compare_digest(expected, s): raise AuthError('invalid signature')
    now=time.time(); skew=cfg.clock_skew_seconds
    if claims.get('iss') != cfg.issuer: raise AuthError('invalid issuer')
    aud=claims.get('aud');
    if cfg.audience not in (aud if isinstance(aud,list) else [aud]): raise AuthError('invalid audience')
    if not claims.get('sub'): raise AuthError('missing subject')
    if 'exp' not in claims or now - skew > float(claims['exp']): raise AuthError('expired token')
    if 'nbf' in claims and now + skew < float(claims['nbf']): raise AuthError('token not yet valid')
    return claims

def audit(conn, action: str, outcome: str, *, actor_id=None, entity_type='SecurityEvent', entity_id='-', reason=None, correlation_id=None, metadata=None):
    return insert(conn,'audit_logs',actor_id=actor_id,actor_type='USER' if actor_id else 'SYSTEM',action=action,entity_type=entity_type,entity_id=entity_id,correlation_id=correlation_id,outcome=outcome,reason=reason,audit_kind='TECHNICAL',metadata_json=metadata or {})

def authenticate_bearer(conn, token: str, cfg: AuthConfig=AuthConfig()):
    claims=validate_jwt(token,cfg); iss=claims['iss']; sub=claims['sub']
    row=conn.execute('select * from users where external_issuer=? and external_subject=?',(iss,sub)).fetchone()
    username=claims.get(cfg.username_claim) or sub; email=claims.get(cfg.email_claim) or f'{sub}@example.invalid'; display=claims.get('name') or username
    if row:
        if row['account_status'] != 'ACTIVE' or not row['is_interactive_login_allowed']:
            audit(conn,'AUTH_NON_ACTIVE_ACCOUNT','DENIED',actor_id=row['id'],entity_type='User',entity_id=row['id'],reason=row['account_status'])
            raise AuthError('account not active')
        conn.execute('update users set username=?, email=?, display_name=?, last_login_at=CURRENT_TIMESTAMP, updated_at=CURRENT_TIMESTAMP where id=?',(username,email,display,row['id']))
        user_id=row['id']; audit(conn,'AUTH_LOGIN','SUCCESS',actor_id=user_id,entity_type='User',entity_id=user_id)
    else:
        if not cfg.allow_auto_provision: raise AuthError('auto provisioning disabled')
        profile_id=_match_profile(conn, claims, cfg)
        status='ACTIVE' if profile_id or cfg.allow_limited_without_profile else 'PENDING_LINK'
        user_id=insert(conn,'users',username=username,email=email,display_name=display,account_status=status,employee_profile_id=profile_id,external_issuer=iss,external_subject=sub,last_login_at='CURRENT_TIMESTAMP')
        audit(conn,'AUTH_ACCOUNT_CREATED','SUCCESS',actor_id=user_id,entity_type='User',entity_id=user_id)
        audit(conn,'AUTH_PROFILE_LINKED' if profile_id else 'AUTH_PROFILE_NOT_LINKED','SUCCESS' if profile_id else 'WARNING',actor_id=user_id,entity_type='EmployeeProfile',entity_id=profile_id or '-')
    user=conn.execute('select * from users where id=?',(user_id,)).fetchone()
    if user['account_status'] != 'ACTIVE' or not user['is_interactive_login_allowed']:
        audit(conn,'AUTH_NON_ACTIVE_ACCOUNT','DENIED',actor_id=user_id,entity_type='User',entity_id=user_id,reason=user['account_status'])
        raise AuthError('account not active')
    conn.commit(); return user

def _match_profile(conn, claims, cfg):
    candidates=[]
    for col,val in [('employee_number',claims.get(cfg.employee_claim)),('corporate_username',claims.get(cfg.username_claim)),('corporate_email',claims.get(cfg.email_claim))]:
        if not val: continue
        rows=conn.execute(f'select id from employee_profiles where {col}=?',(val,)).fetchall()
        if len(rows)==1: return rows[0]['id']
        if len(rows)>1: candidates+=rows
    return None

class AuthorizationService:
    def __init__(self, conn, now='2026-07-10T00:00:00Z'): self.conn=conn; self.now=now
    def _active_assignments(self, user_id):
        return self.conn.execute("""select ura.*, sr.code role_code from user_role_assignments ura join system_roles sr on sr.id=ura.role_id where ura.user_id=? and ura.status='ACTIVE' and sr.is_active=1 and ura.valid_from<=? and (ura.valid_to is null or ura.valid_to>=?)""",(user_id,self.now,self.now)).fetchall()
    def permissions(self,user_id):
        return sorted({r['code'] for r in self.conn.execute("""select p.code from permissions p join role_permissions rp on rp.permission_id=p.id join user_role_assignments ura on ura.role_id=rp.role_id join system_roles sr on sr.id=ura.role_id where ura.user_id=? and p.is_active=1 and sr.is_active=1 and ura.status='ACTIVE' and ura.valid_from<=? and (ura.valid_to is null or ura.valid_to>=?)""",(user_id,self.now,self.now))})
    def has_permission(self,user_id,permission): return permission in self.permissions(user_id)
    def scopes(self,user_id):
        ids=[a['id'] for a in self._active_assignments(user_id)]
        if not ids: return []
        q=','.join('?'*len(ids))
        return self.conn.execute(f"select s.*, ura.role_id, sr.code role_code from authorization_scopes s join user_role_assignments ura on ura.id=s.role_assignment_id join system_roles sr on sr.id=ura.role_id where s.role_assignment_id in ({q}) and s.status='ACTIVE' and s.valid_from<=? and (s.valid_to is null or s.valid_to>=?)",(*ids,self.now,self.now)).fetchall()
    def can(self,user_id,permission,resource=None):
        user=self.conn.execute('select * from users where id=?',(user_id,)).fetchone()
        if not user or user['account_status']!='ACTIVE' or not self.has_permission(user_id,permission): return False
        if resource is None: return True
        for s in self.scopes(user_id):
            if s['scope_type']=='GLOBAL' and s['role_code'] in ADMIN_GLOBAL_ROLES: return True
            if _scope_matches(self.conn,user,s,resource): return True
        audit(self.conn,'AUTHZ_ACCESS_DENIED','DENIED',actor_id=user_id,entity_type=resource.get('type','Resource'),entity_id=resource.get('id','-'),reason=permission)
        return False

def _scope_matches(conn,user,s,resource):
    typ=s['scope_type']; rid=resource.get('id')
    if typ=='SELF': return resource.get('type') in {'User','EmployeeProfile'} and rid in {user['id'], user['employee_profile_id']}
    if typ=='APPLICATION': return resource.get('application_id',rid)==s['entity_id']
    if typ=='DATA_PROCESSING_PURPOSE': return resource.get('purpose_id',rid)==s['entity_id']
    if typ=='EMPLOYEE': return resource.get('employee_profile_id',rid)==s['entity_id']
    if typ=='COMPANY': return resource.get('company')==s['entity_id']
    if typ=='SUBORDINATES': return resource.get('manager_employee_id')==user['employee_profile_id']
    if typ=='ORGANIZATION_UNIT':
        ou=resource.get('organization_unit_id',rid)
        return ou==s['entity_id'] or (s['include_descendants'] and _is_descendant(conn,ou,s['entity_id']))
    return False

def _is_descendant(conn, child, ancestor):
    cur=child
    while cur:
        row=conn.execute('select parent_id from organization_units where id=?',(cur,)).fetchone()
        cur=row['parent_id'] if row else None
        if cur==ancestor: return True
    return False
