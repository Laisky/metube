"""Opt-in integration against a dedicated synthetic loopback TLS issuer fixture.

Fixture schema is produced by the GraphQL provider's native integration setup.
Never point this script at production or supply real credentials. The local
fixture's explicit revoke route changes synthetic fixture state only.
"""
import argparse, asyncio,json,ssl,time,tempfile
from pathlib import Path
from urllib.parse import parse_qs,urlsplit
from aiohttp import ClientSession,ClientTimeout,web
from tenant_sso import LaiskySSO
from tenant_auth import Sessions
from tenant_storage import DirectoryStorage

parser=argparse.ArgumentParser()
parser.add_argument('fixture', type=Path)
parser.add_argument('--scoped-only', action='store_true')
parser.add_argument('--login-only', action='store_true', help='Qualify native login/code replay and namespace only; full run also needs mutable authority fixture')
args=parser.parse_args()
info=json.loads(args.fixture.read_text())
issuer=urlsplit(info['url'])
assert issuer.scheme == 'https' and issuer.hostname in ('127.0.0.1','localhost') and not issuer.username
ssl_context=ssl.create_default_context(cafile=info['tls_ca_file'])
class NativeTestTransport(LaiskySSO):
    async def request(self,path,body,bearer=None,origin=None):
        headers={'Accept':'application/json'}
        if bearer: headers['Authorization']='Bearer '+bearer
        if origin: headers['Origin']=origin
        async with ClientSession(timeout=ClientTimeout(total=5)) as client:
            async with client.post(info['url']+path,json=body,headers=headers,ssl=ssl_context,allow_redirects=False) as response:
                if response.status in (400,401,403): return None
                if response.status==204:return {}
                if response.status!=200: raise OSError(f'fixture HTTP {response.status} for {path}')
                return await response.json()
    async def _post(self,path,body,bearer=None):
        return await self.request(path,body,bearer)

async def main():
    provider=NativeTestTransport(callback='https://localhost:18747/auth/sso/callback',scoped_keys=True,
        ordinary_public_key=info['ordinary_public_key'], scoped_public_key=info['scoped_public_key'])
    async with ClientSession(timeout=ClientTimeout(total=5)) as client:
        async with client.get(info['url']+'/sso/api-key/metadata', ssl=ssl_context, allow_redirects=False) as r:
            if r.status != 200: raise OSError('scoped metadata unavailable')
            metadata=await r.json()
            from Cryptodome.PublicKey import ECC
            assert metadata['issuer']=='laisky-sso-api-key' and ECC.import_key(metadata['public_key_pem']).export_key(format='raw') == provider.scoped_pin.export_key(format='raw')
    print('actual provider: independent scoped signing pin matches issuer metadata PASS')
    sessions=Sessions(provider)
    async def sign_in(kind,credential,selected_key=None):
        # Direct API-key and ordinary sign-in share the standard central entry.
        # Only explicit named-key selection requests key-selection mode.
        cookie,redirect=provider.begin(key_login=selected_key is not None)
        assert ('key_login' in parse_qs(urlsplit(redirect).query)) == (selected_key is not None)
        params=parse_qs(urlsplit(parse_qs(urlsplit(redirect).query)['redirect_to'][0]).query)
        state=params['sso_state'][0]
        binding={'client_id':'metube','redirect_uri':provider.callback,'state':state,
            'code_challenge':params['sso_challenge'][0], 'code_challenge_method':'S256'}
        path='/sso/api-key/code' if kind=='key' else '/sso/code'
        if selected_key:
            path='/sso/api-key/select'
            binding['token_id']=selected_key
        proof=await provider.request(path,binding,credential,'https://sso.laisky.com')
        assert proof and proof.get('code'), path+' proof denied'
        handle=await provider.redeem(cookie,state,proof['code'])
        session,principal=await sessions.accept_handle(handle)
        try:
            await provider.redeem(cookie,state,proof['code'])
        except web.HTTPUnauthorized:pass
        else:raise AssertionError('one-use code accepted again')
        return handle,session,principal
    h1,s1,p1=await sign_in('key',info['first_api_key'])
    h2,s2,p2=await sign_in('key',info['second_api_key'])
    hb,sb,pb=await sign_in('key',info['other_api_key'])
    assert p1.uid==p2.uid==info['first_uid'] and pb.uid==info['other_uid']!=p1.uid
    assert p1.key_id==info['first_key_id'] and p2.key_id==info['second_key_id'] and pb.key_id==info['other_key_id']
    print('actual provider: two keys same owner, cross-owner distinct, exact SSO UID and key UUID PASS')
    _,_,selected=await sign_in('username',info['username_token'],selected_key=info['second_key_id'])
    assert selected.uid==p1.uid and selected.key_id==p2.key_id
    print('actual provider: named key selection from username authority PASS')
    if args.scoped_only:
        pu=p1
    else:
        hu,su,pu=await sign_in('username',info['username_token'])
        assert pu.uid==p1.uid and pu.key_id is None
        print('actual provider: username code and key code converge on same canonical UID PASS')
    with tempfile.TemporaryDirectory() as tmp:
        root=Path(tmp)
        storage=DirectoryStorage(root)
        assert storage.for_identity(p1.namespace)!=storage.for_identity(p2.namespace)
        assert storage.for_identity(pb.namespace)!=storage.for_identity(p1.namespace)
        assert storage.for_identity(selected.namespace)==storage.for_identity(p2.namespace)
        if not args.scoped_only:
            assert storage.for_identity(pu.namespace)!=storage.for_identity(p1.namespace)
        storage.close()
        print('actual provider: independently scoped individual keys and ordinary login PASS')
    if args.login_only:
        return
    before=provider._credentials[h1].refresh
    provider._credentials[h1].expires=time.time()+1 # exercise real refresh without waiting five minutes
    assert (await sessions.authenticate(s1)).uid==p1.uid
    assert provider._credentials[h1].refresh!=before
    print('actual provider: consumer serialized refresh rotated opaque reference, stable tenant PASS')
    old=sessions.logout(s1); assert old==h1
    await provider.revoke(old)
    try:await sessions.authenticate(s1)
    except web.HTTPUnauthorized:pass
    else:raise AssertionError('old local session accepted')
    assert (await sessions.authenticate(s2)).uid==p2.uid
    await provider.request('/fixture/revoke/'+info['other_key_id'],{})
    try:await sessions.authenticate(sb)
    except web.HTTPUnauthorized:pass
    else:raise AssertionError('authority revoked key accepted')
    assert (await sessions.authenticate(s2)).uid==p2.uid
    print('actual provider: explicit revoke and authoritative key revocation deny old session, other owner/session unaffected PASS')
    await provider.request('/fixture/expire/'+info['second_key_id'], {})
    try:
        await sessions.authenticate(s2)
    except web.HTTPUnauthorized:
        pass
    else:
        raise AssertionError('expired authority key accepted')
    print('actual provider: authoritative key expiry denies existing application session PASS')

asyncio.run(main())
