#!/usr/bin/env python3
"""Tests of the bridge signer tool (signatario_gnb.py) with a stand-in node and a stand-in gnb-cli.

What the tool hands to gnb-cli is the interface held here: the flags that select the chain, the
node's port on every call, the password by the environment, and `--yes` on policysign. The signer
has no terminal; its own checks (vaultcheckrelease on its own node, one release per burn) are its
review, and without `--yes` the real command asks a question nobody answers and signs nothing.

The stand-in gnb-cli behaves as the real command does at these three points (held on the real
binary by node/tests/policysign_unattended_cli.rs): it refuses policysign without `--yes`, and
without a password in the environment. The whole path on three real regtest nodes is the
rehearsal script beside this file (ensaio_gnb.sh).

Run: python3 tools/ponte/test_signatario_gnb.py
"""
import http.server
import json
import os
import subprocess
import sys
import tempfile
import textwrap
import threading
import time
import unittest
from pathlib import Path

SIGNER = Path(__file__).resolve().parent / 'signatario_gnb.py'
PASSWORD = 'Correct-Horse-9-battery'

FAKE_CLI = textwrap.dedent('''\
    #!/usr/bin/env python3
    import json, os, sys
    args = sys.argv[1:]
    with open(os.environ['FAKE_CLI_LOG'], 'a') as f:
        f.write(json.dumps({'argv': args, 'password': os.environ.get('GNB_WALLET_PASSWORD')}) + '\\n')
    if 'vaultcheckrelease' in args:
        print(os.environ.get('FAKE_RELEASE_VERDICT', '{"ok": true, "fee": "66678", "burn_marker": "obb1qmarker"}'))
    elif 'vaultchecklock' in args:
        print(json.dumps({'ok': True, 'lock_txid': args[args.index('vaultchecklock') + 2], 'amount': '400000',
                          'l2_recipient': '0x' + 'ab' * 20, 'block_hash': 'cd' * 32, 'block_height': 307,
                          'confirmations': 12}))
    elif 'policysign' in args:
        if '--yes' not in args:
            sys.stderr.write('Sign this policy spend? [y/N] Error: not signed\\n')
            sys.exit(1)
        if not os.environ.get('GNB_WALLET_PASSWORD'):
            sys.stderr.write('Wallet password: Failed to read password\\n')
            sys.exit(1)
        print('Signed as key 1; 1 of 3 signatures present.')
    else:
        sys.exit(2)
''')


class Node:
    """A node as far as the signer's check_node can tell."""

    def __init__(self, chain_id, syncing=False, tip_age=5):
        answers = {
            'getnetworkinfo': {'chain_id': chain_id, 'syncing': syncing},
            'getdaginfo': {'tip': 'ab' * 32, 'tip_height': 317},
            'getblock': {'timestamp': int(time.time()) - tip_age},
        }
        self.calls = calls = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802 - the name http.server calls
                request = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
                calls.append(request['method'])
                body = json.dumps({'jsonrpc': '2.0', 'id': request['id'],
                                   'result': answers.get(request['method'])}).encode()
                self.send_response(200)
                self.send_header('Content-Type', 'application/json')
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        self.server = http.server.HTTPServer(('127.0.0.1', 0), Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class SignerTool(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        d = self.d = Path(self.tmp.name)
        self.cli = d / 'fake-gnb-cli'
        self.cli.write_text(FAKE_CLI)
        self.cli.chmod(0o755)
        self.log = d / 'cli.log'
        (d / 'vault.json').write_text(json.dumps({'version': 1, 'network': 'testnet', 'address': 'gnb1nvault'}))
        (d / 'spend.json').write_text(json.dumps({'tx': 'aa' * 40}))
        (d / 'pw').write_text(PASSWORD + '\n')
        self.burn_id = 'b7' * 32
        self.nodes = []

    def tearDown(self):
        for n in self.nodes:
            n.close()
        self.tmp.cleanup()

    def node(self, chain_id, **kw):
        n = Node(chain_id, **kw)
        self.nodes.append(n)
        return n

    def burn(self, recipient):
        (self.d / 'burn.json').write_text(json.dumps({
            'burn_id': self.burn_id, 'gnb_recipient': recipient, 'amount_sats': '100000', 'finalized': True}))

    def run_signer(self, command, node, *extra, env=None):
        base = {k: v for k, v in os.environ.items() if k not in ('GNB_WALLET_PASSWORD', 'GNB_WALLET_PASSWORD_FILE')}
        base.update({'FAKE_CLI_LOG': str(self.log)}, **(env or {}))
        argv = [sys.executable, str(SIGNER), command, '--vault', str(self.d / 'vault.json'),
                '--rpc-port', str(node.port), '--cli', str(self.cli), '--journal', str(self.d / 'journal'), *extra]
        done = subprocess.run(argv, capture_output=True, text=True, env=base, stdin=subprocess.DEVNULL)
        return done.returncode, json.loads(done.stdout) if done.stdout.strip().startswith('{') else done.stdout

    def release(self, node, *extra, env=None):
        return self.run_signer('release', node, '--spend', str(self.d / 'spend.json'), '--burn', str(self.d / 'burn.json'),
                               '--key', str(self.d / 'key.json'), '--password-file', str(self.d / 'pw'), *extra, env=env)

    def cli_calls(self):
        return [json.loads(line) for line in self.log.read_text().splitlines()] if self.log.exists() else []

    def test_release_on_obenblock_regtest_hands_policysign_chain_port_password_and_yes(self):
        node = self.node('0x4f420002')          # lower case, as the node prints it
        self.burn('obb1trecipient')
        code, out = self.release(node, '--chain', 'obenblock')
        self.assertEqual(code, 0, out)
        self.assertIs(out['signed'], True)
        self.assertEqual(out['policysign'], ['Signed as key 1; 1 of 3 signatures present.'])
        check, sign = self.cli_calls()
        chain = ['--chain', 'obenblock', '--regtest', '--rpc-port', str(node.port)]
        self.assertEqual(check['argv'], chain + ['vaultcheckrelease', str(self.d / 'vault.json'), str(self.d / 'spend.json'),
                                                 self.burn_id, 'obb1trecipient', '100000'])
        self.assertEqual(sign['argv'], chain + ['policysign', str(self.d / 'spend.json'), str(self.d / 'key.json'), '--yes'])
        self.assertEqual(sign['password'], PASSWORD, 'the password of --password-file reaches policysign by the environment')
        self.assertIsNone(check['password'], 'and only policysign')
        self.assertTrue((self.d / 'journal' / 'releases' / f'{self.burn_id}.json').exists())

    def test_release_on_gnb_keeps_its_command_line(self):
        node = self.node('0x474E0002')          # upper case: the number is compared, not the text
        self.burn('gnb1trecipient')
        code, out = self.release(node)
        self.assertEqual(code, 0, out)
        check, sign = self.cli_calls()
        self.assertEqual(check['argv'][:3], ['--rpc-port', str(node.port), 'vaultcheckrelease'])
        self.assertEqual(sign['argv'], ['--rpc-port', str(node.port), 'policysign', str(self.d / 'spend.json'),
                                        str(self.d / 'key.json'), '--yes'])

    def test_a_refused_release_check_never_reaches_policysign(self):
        node = self.node('0x4f420002')
        self.burn('obb1trecipient')
        code, out = self.release(node, '--chain', 'obenblock',
                                 env={'FAKE_RELEASE_VERDICT': '{"ok": false, "reason": "output 0 does not pay the burn\'s recipient"}'})
        self.assertEqual(code, 1)
        self.assertEqual((out['signed'], out['reason']), (False, "output 0 does not pay the burn's recipient"))
        self.assertEqual([c['argv'][c['argv'].index('--rpc-port') + 2] for c in self.cli_calls()], ['vaultcheckrelease'])
        self.assertFalse((self.d / 'journal' / 'releases' / f'{self.burn_id}.json').exists())

    def test_a_node_on_another_network_is_refused_before_any_command(self):
        self.burn('obb1trecipient')
        for chain_id in ('0x4f420001', '0x474e0002', 'regtest', None):
            code, out = self.release(self.node(chain_id), '--chain', 'obenblock')
            self.assertEqual((code, out['reason']), (1, 'the GnB node is on another network'), chain_id)
        code, out = self.release(self.node('0x4f420002', syncing=True), '--chain', 'obenblock')
        self.assertEqual((code, out['reason']), (1, 'the GnB node is still syncing'))
        code, out = self.release(self.node('0x4f420002', tip_age=3 * 3600), '--chain', 'obenblock')
        self.assertEqual(code, 1)
        self.assertIn('stalled node', out['reason'])
        self.assertEqual(self.cli_calls(), [], 'no gnb-cli call was made')

    def test_a_recipient_of_the_other_chain_is_refused(self):
        self.burn('gnb1trecipient')
        code, out = self.release(self.node('0x4f420002'), '--chain', 'obenblock')
        self.assertEqual((code, out['reason']), (1, 'gnb_recipient must be a obb1… address'))
        self.assertEqual(self.cli_calls(), [])

    def test_one_release_per_burn(self):
        node = self.node('0x4f420002')
        self.burn('obb1trecipient')
        self.assertEqual(self.release(node, '--chain', 'obenblock')[0], 0)
        # The same release again is signed again (a retry); another transaction for the same burn is not.
        self.assertEqual(self.release(node, '--chain', 'obenblock')[0], 0)
        (self.d / 'spend.json').write_text(json.dumps({'tx': 'bb' * 40}))
        code, out = self.release(node, '--chain', 'obenblock')
        self.assertEqual((code, out['reason']), (1, 'this signer already signed a different release for this burn'))
        self.assertEqual(sum('policysign' in c['argv'] for c in self.cli_calls()), 2)

    def test_lock_passes_the_chain_the_port_and_the_finalized_rule(self):
        node = self.node('0x4f420002')
        txid = 'd3' * 32
        code, out = self.run_signer('lock', node, '--txid', txid, '--finalized', '--chain', 'obenblock')
        self.assertEqual(code, 0, out)
        self.assertEqual((out['rule'], out['gnb_chain_id'], out['gnb_block_height']), ('powit-finalized', '0x4F420002', 307))
        (call,) = self.cli_calls()
        self.assertEqual(call['argv'], ['--chain', 'obenblock', '--regtest', '--rpc-port', str(node.port), 'vaultchecklock',
                                        str(self.d / 'vault.json'), txid, '--min-conf', '1000', '--min-amount', '0', '--finalized'])


if __name__ == '__main__':
    unittest.main()
