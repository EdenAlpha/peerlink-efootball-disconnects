"""Signed, encrypted commands for the owner's temporary Android test phone.

Only public keys and encrypted envelopes enter the public repository. Inspect
each screenshot before deciding the next UI action. No game states are forged.
"""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import signal
import subprocess
import time
from Crypto.Cipher import AES, PKCS1_OAEP
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Random import get_random_bytes
from Crypto.Signature import pss

CMD_BRANCH = 'live-cmd-celebration-20261124'
RES_BRANCH = 'live-res-celebration-20261124'
AAD = b'peerlink-owner-phone-lab-v1'


def queue_branches(run_id, update_guest):
    if update_guest:
        return f'live-cmd-efootball-update-{run_id}', f'live-res-efootball-update-{run_id}'
    return CMD_BRANCH, RES_BRANCH


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':')).encode()


def encode(value):
    return base64.b64encode(value).decode()


def decode(value):
    return base64.b64decode(value, validate=True)


def seal(payload, recipient, signer):
    key = get_random_bytes(32)
    cipher = AES.new(key, AES.MODE_GCM, nonce=get_random_bytes(12))
    cipher.update(AAD)
    ciphertext, tag = cipher.encrypt_and_digest(canonical(payload))
    result = {'v': 1, 'key': encode(PKCS1_OAEP.new(recipient, hashAlgo=SHA256).encrypt(key)),
              'nonce': encode(cipher.nonce), 'ciphertext': encode(ciphertext), 'tag': encode(tag)}
    result['signature'] = encode(pss.new(signer).sign(SHA256.new(canonical(result))))
    return result


def unseal(envelope, recipient, sender):
    value = dict(envelope)
    signature = decode(value.pop('signature'))
    if value.get('v') != 1:
        raise ValueError('Unknown protocol version')
    pss.new(sender).verify(SHA256.new(canonical(value)), signature)
    key = PKCS1_OAEP.new(recipient, hashAlgo=SHA256).decrypt(decode(value['key']))
    cipher = AES.new(key, AES.MODE_GCM, nonce=decode(value['nonce']))
    cipher.update(AAD)
    return json.loads(cipher.decrypt_and_verify(decode(value['ciphertext']), decode(value['tag'])))


def api(path, payload=None, optional=False):
    command = ['gh', 'api', path]
    if payload is not None:
        command += ['--method', 'POST', '--input', '-']
    result = subprocess.run(command, input=None if payload is None else canonical(payload),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40)
    if result.returncode:
        if optional and b'404' in result.stderr:
            return None
        raise RuntimeError('GitHub lab transport request failed')
    return json.loads(result.stdout)


def read_file(repository, branch, path):
    data = api(f'repos/{repository}/contents/{path}?ref={branch}', optional=True)
    if data is None:
        return None
    if data.get('encoding') != 'base64':
        data = api(f'repos/{repository}/git/blobs/{data["sha"]}')
    return base64.b64decode(data['content'])


def put_file(repository, branch, path, data):
    old = api(f'repos/{repository}/contents/{path}?ref={branch}', optional=True)
    value = {'branch': branch, 'message': f'Update temporary phone lab {path}', 'content': encode(data)}
    if old is not None:
        value['sha'] = old['sha']
    result = subprocess.run(['gh', 'api', f'repos/{repository}/contents/{path}', '--method', 'PUT', '--input', '-'],
                            input=canonical(value), stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=40)
    if result.returncode:
        raise RuntimeError('GitHub lab transport update failed')


def ensure_branch(repository, name):
    if api(f'repos/{repository}/git/ref/heads/{name}', optional=True) is None:
        head = api(f'repos/{repository}/git/ref/heads/main')['object']['sha']
        api(f'repos/{repository}/git/refs', {'ref': 'refs/heads/' + name, 'sha': head})


def run_command(request, work):
    request_id = request['id']
    if not re.fullmatch(r'[a-zA-Z0-9_-]{1,80}', request_id):
        raise ValueError('Invalid request identifier')
    timeout = max(1, min(int(request.get('timeout', 120)), 900))
    out, err = work / ('stdout-' + request_id), work / ('stderr-' + request_id)
    # Linux limits the size of a single argv element. Large signed commands
    # must be read from a private file instead of being passed to bash -c.
    script = work / ('command-' + request_id + '.sh')
    created = False
    try:
        fd = os.open(script, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(request['command'])
        with out.open('wb') as stdout, err.open('wb') as stderr:
            try:
                process = subprocess.Popen(['/bin/bash', '-e', '-o', 'pipefail', str(script)],
                                           stdout=stdout, stderr=stderr, start_new_session=True)
                try:
                    exit_code = process.wait(timeout=timeout)
                except subprocess.TimeoutExpired:
                    os.killpg(process.pid, signal.SIGKILL)
                    exit_code = process.wait()
            except OSError as error:
                stderr.write(('Unable to start command: ' + str(error) + '\n').encode())
                exit_code = 1
    except OSError as error:
        out.write_bytes(b'')
        err.write_text('Unable to prepare command: ' + str(error) + '\n', encoding='utf-8')
        exit_code = 1
    finally:
        if created:
            script.unlink(missing_ok=True)
    response = {'id': request_id, 'exit_code': exit_code,
                'stdout_b64': encode(out.read_bytes()[-262144:]),
                'stderr_b64': encode(err.read_bytes()[-262144:])}
    if request.get('file'):
        path = Path(request['file'])
        try:
            if path.is_file() and path.stat().st_size <= 8 * 1024 * 1024:
                response['file_b64'], response['file_name'] = encode(path.read_bytes()), path.name
        except OSError as error:
            # A privileged research command can create a file the queue
            # worker cannot read. Report that attachment error without
            # losing the command result or terminating the owned lab.
            response['attachment_error'] = type(error).__name__
    return response


def main():
    repository = os.environ['GITHUB_REPOSITORY']
    run_id = os.environ['GITHUB_RUN_ID']
    update_guest = os.environ.get('LAB_MODE') == 'efootball-update'
    phone = 'redroid-update-guest' if update_guest else 'redroid-a'
    command_branch, response_branch = queue_branches(run_id, update_guest)
    work = Path('/tmp/peerlink-kickoff')
    work.mkdir(mode=0o700, exist_ok=True)
    os.umask(0o077)
    controller = RSA.import_key(Path('research/kickoff-phone-controller.pub').read_bytes())
    server = RSA.generate(3072)
    (work / 'server-private.pem').write_bytes(server.export_key())
    ensure_branch(repository, command_branch)
    ensure_branch(repository, response_branch)
    boot = subprocess.run(['sudo', 'docker', 'exec', phone, 'getprop', 'sys.boot_completed'],
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=True)
    status = {'run_id': run_id, 'source_commit': os.environ['GITHUB_SHA'],
              'boot_completed': boot.stdout.decode().strip(), 'server_public_key': server.public_key().export_key().decode(),
              'controller_fingerprint': hashlib.sha256(controller.export_key()).hexdigest(),
              'expires_utc_epoch': int(time.time()) + 300 * 60}
    put_file(repository, response_branch, 'status.json', canonical(status))
    print('OWNER_PHONE_LAB_READY', flush=True)
    seen = set()
    while time.time() < status['expires_utc_epoch']:
        try:
            raw = read_file(repository, command_branch, 'cmd.txt')
            if raw is None:
                time.sleep(10)
                continue
            request = unseal(json.loads(raw), server, controller)
            request_id = request['id']
            if request_id not in seen:
                seen.add(request_id)
                if request.get('stop'):
                    break
                result = run_command(request, work)
                put_file(repository, response_branch, 'response-' + request_id + '.json',
                         canonical(seal(result, controller, server)))
                print('OWNER_PHONE_COMMAND_FINISHED', request_id, result['exit_code'], flush=True)
        except (ValueError, KeyError, TypeError):
            print('OWNER_PHONE_REJECTED_INVALID_ENVELOPE', flush=True)
        except RuntimeError:
            print('OWNER_PHONE_TRANSPORT_RETRY', flush=True)
        time.sleep(10)


if __name__ == '__main__':
    main()
