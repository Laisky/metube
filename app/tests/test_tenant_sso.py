"""Mock issuer contract only: never send a real credential or call the network."""
import base64
import json
from urllib.parse import parse_qs, urlsplit

import pytest
from aiohttp import web
from tenant_sso import LaiskySSO

UID = '0194d5f8-19f7-7f7b-a8d3-421a60f8d8ab'


def token(**claims):
    payload = base64.urlsafe_b64encode(json.dumps(claims).encode()).decode().rstrip('=')
    return 'test.' + payload + '.signature'


@pytest.mark.asyncio
async def test_registered_code_username_and_state_binding():
    sso = LaiskySSO(clock=lambda: 100)
    calls = []
    profile = {'id': UID, 'username': 'Synthetic User'}

    async def post(path, body, bearer=None):
        calls.append((path, body, bearer))
        if path == '/sso/token':
            return {'token_type': 'Bearer', 'access_token': token(iss='laisky-sso', uid=UID, sub=UID, exp=1000)}
        return {'data': {'WhoAmI': dict(profile)}}

    sso._post = post
    cookie, url = sso.begin()
    target = parse_qs(urlsplit(url).query)['redirect_to'][0]
    query = parse_qs(urlsplit(target).query)
    assert query['sso_client_id'] == ['metube'] and query['sso_challenge_method'] == ['S256']
    assert 'access_token' not in url and 'code_verifier' not in url
    state = query['sso_state'][0]
    handle = await sso.redeem(cookie, state, 'synthetic-code')
    principal = await sso.inspect(handle)
    assert principal.uid == UID
    assert principal.public_identity == {'kind': 'account', 'name': 'Synthetic User'}
    assert calls[-1][1] == {'query': 'query { WhoAmI { id username } }'}
    profile['id'] = 'wrong-uid'
    assert await sso.inspect(handle) is None
    profile['id'] = UID
    profile['username'] = 'bad\nname'
    assert (await sso.inspect(handle)).public_identity == {'kind': 'account'}
    profile.pop('username')
    assert (await sso.inspect(handle)).public_identity == {'kind': 'account'}
    assert calls[0][1]['code_verifier'] and calls[0][1]['redirect_uri'] == sso.callback
    with pytest.raises(web.HTTPUnauthorized):
        await sso.redeem(cookie, state, 'synthetic-code')
    cookie, _ = sso.begin()
    with pytest.raises(web.HTTPUnauthorized):
        await sso.redeem(cookie, 'wrong-state', 'synthetic-code')


@pytest.mark.asyncio
async def test_scoped_key_refresh_keeps_identity_and_revoke_denies():
    now = [100]
    sso = LaiskySSO(scoped_keys=True, clock=lambda: now[0])
    active = [True]
    refresh_calls = []

    def response(exp):
        return {'token_type': 'Bearer', 'access_token': token(iss='laisky-sso-api-key', aud=['metube'], scope='metube:access',
            uid=UID, sub=UID, token_id='synthetic-key-id', exp=exp), 'refresh_token': 'r-'+str(exp), 'refresh_expires_in': 3600}

    async def post(path, body, bearer=None):
        if path == '/sso/token':
            return response(400)
        if path == '/sso/api-key/refresh':
            refresh_calls.append(bearer)
            return response(690)
        return {'active': active[0], 'uid': UID, 'token_id': 'synthetic-key-id', 'scope': 'metube:access', 'key_name': 'Synthetic label'}

    sso._post = post
    cookie, url = sso.begin()
    target = parse_qs(urlsplit(url).query)['redirect_to'][0]
    handle = await sso.redeem(cookie, parse_qs(urlsplit(target).query)['sso_state'][0], 'synthetic-code')
    assert (await sso.inspect(handle)).uid == UID
    now[0] = 395
    principal = await sso.inspect(handle)
    assert principal.key_id == 'synthetic-key-id'
    assert principal.public_identity['name'] == 'Synthetic label'
    assert 'synthetic-key-id' not in str(principal.public_identity)
    assert refresh_calls == ['r-400']
    active[0] = False
    assert await sso.inspect(handle) is None
    disabled = LaiskySSO(clock=lambda: now[0])
    with pytest.raises(ValueError):
        disabled._parse_credential(response(690))


def test_distinct_pinned_ed25519_issuers_are_not_interchangeable():
    from Cryptodome.PublicKey import ECC
    from Cryptodome.Signature import eddsa
    ordinary = ECC.generate(curve='Ed25519')
    scoped = ECC.generate(curve='Ed25519')
    ordinary_pem = ordinary.public_key().export_key(format='PEM')
    scoped_pem = scoped.public_key().export_key(format='PEM')
    with pytest.raises(ValueError, match='must differ'):
        LaiskySSO(ordinary_public_key=ordinary_pem, scoped_public_key=ordinary_pem)
    sso = LaiskySSO(scoped_keys=True, clock=lambda: 100, ordinary_public_key=ordinary_pem, scoped_public_key=scoped_pem)
    def sign(key, **claims):
        encode = lambda value: base64.urlsafe_b64encode(value).decode().rstrip('=')
        raw = encode(b'{"alg":"EdDSA"}') + '.' + encode(json.dumps(claims).encode())
        return raw + '.' + encode(eddsa.new(key, 'rfc8032').sign(raw.encode()))
    generic = {'iss':'laisky-sso','uid':UID,'sub':UID,'exp':200}
    restricted = {'iss':'laisky-sso-api-key','uid':UID,'sub':UID,'exp':200,'aud':['metube'],'scope':'metube:access','token_id':'synthetic-key-id'}
    assert sso._parse_credential({'token_type':'Bearer','access_token':sign(ordinary,**generic)}).uid == UID
    assert sso._parse_credential({'token_type':'Bearer','access_token':sign(scoped,**restricted),'refresh_token':'synthetic-ref','refresh_expires_in':500}).key_id == 'synthetic-key-id'
    with pytest.raises(ValueError):
        sso._parse_credential({'token_type':'Bearer','access_token':sign(scoped,**generic)})
    with pytest.raises(ValueError):
        sso._parse_credential({'token_type':'Bearer','access_token':sign(ordinary,**restricted),'refresh_token':'synthetic-ref','refresh_expires_in':500})
