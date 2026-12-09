"""Single-customer encrypted relay. Run ONE process behind HTTPS termination.

Only encrypted jobs/results are kept, in bounded memory for at most 120 seconds.
Restart drops pending jobs; agents automatically reconnect. No documents on disk.
"""
import hmac
import json
import os
import re
import time
from starlette.applications import Starlette
from starlette.requests import Request
from starlette.responses import JSONResponse
from starlette.routing import Route

def create_app(agent_token, controller_token):
    if min(len(agent_token),len(controller_token)) < 32 or agent_token == controller_token:
        raise ValueError('Two distinct strong relay credentials are required')
    jobs = {}
    last_seen = [0.0]

    def authenticated(request, expected):
        return hmac.compare_digest(request.headers.get('authorization','').encode(), ('Bearer '+expected).encode())

    def prune():
        now = time.monotonic()
        for identifier in list(jobs):
            if now - jobs[identifier]['created'] > 120:
                del jobs[identifier]

    async def body(request):
        chunks = bytearray()
        async for chunk in request.stream():
            chunks.extend(chunk)
            if len(chunks) > 512_000:
                raise ValueError('Payload too large')
        data = json.loads(chunks)
        if not isinstance(data,dict) or not isinstance(data.get('payload'),str) or len(data['payload']) > 500_000:
            raise ValueError('Invalid payload')
        return data

    async def health(request):
        return JSONResponse({'status':'ok'})

    async def submit(request):
        if not authenticated(request, controller_token):
            return JSONResponse({'error':'Unauthorized'},401)
        prune()
        if len(jobs) >= 32:
            return JSONResponse({'error':'Queue full'},429)
        try:
            data = await body(request)
            identifier = data.get('id','')
            if not isinstance(identifier,str) or not re.fullmatch('[a-f0-9]{32}',identifier):
                raise ValueError('Invalid id')
            if identifier in jobs:
                return JSONResponse({'error':'Duplicate id'},409)
            jobs[identifier] = {'payload':data['payload'], 'created':time.monotonic(), 'lease':0., 'result':None}
            return JSONResponse({'id':identifier},201)
        except (ValueError,TypeError):
            return JSONResponse({'error':'Invalid request'},400)

    async def job(request):
        if not authenticated(request, controller_token):
            return JSONResponse({'error':'Unauthorized'},401)
        prune()
        identifier = request.path_params['identifier']
        entry = jobs.get(identifier)
        if not entry:
            return JSONResponse({'error':'Expired or unknown job'},404)
        if request.method == 'DELETE':
            del jobs[identifier]
            return JSONResponse({'deleted':True})
        if entry['result'] is not None:
            return JSONResponse({'state':'done','payload':entry['result']})
        return JSONResponse({'state':'pending','agent_online':time.monotonic()-last_seen[0]<15})

    async def poll(request):
        if not authenticated(request, agent_token):
            return JSONResponse({'error':'Unauthorized'},401)
        prune()
        now = time.monotonic()
        last_seen[0] = now
        for identifier, entry in jobs.items():
            if entry['result'] is None and entry['lease'] <= now:
                entry['lease'] = now + 20
                return JSONResponse({'job':{'id':identifier,'payload':entry['payload']}})
        return JSONResponse({'job':None})

    async def result(request):
        if not authenticated(request, agent_token):
            return JSONResponse({'error':'Unauthorized'},401)
        prune()
        identifier = request.path_params['identifier']
        if identifier not in jobs:
            return JSONResponse({'error':'Expired'},404)
        try:
            data = await body(request)
            jobs[identifier]['result'] = data['payload']
            return JSONResponse({'accepted':True})
        except (ValueError,TypeError):
            return JSONResponse({'error':'Invalid request'},400)

    return Starlette(routes=[Route('/health',health), Route('/jobs',submit,methods=['POST']),
        Route('/jobs/{identifier}',job,methods=['GET','DELETE']), Route('/agent/poll',poll),
        Route('/agent/result/{identifier}',result,methods=['POST'])])

def app_factory():
    return create_app(os.environ['AGENT_TOKEN'], os.environ['CONTROLLER_TOKEN'])
