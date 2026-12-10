#!/usr/bin/env python3
"""Testes dos manifestos gerados pelo kustomize (ver tests/CADERNO-DE-TESTES.md, M01–M04).

Roda `kubectl kustomize .` localmente (sem contato com cluster) e verifica a persistência do Pushgateway (M01–M02),
o isolamento atrás do kube-rbac-proxy (M03) e o RBAC de menor privilégio do envio e da coleta (M04).
"""
import subprocess
import unittest
from urllib.parse import urlparse
from pathlib import Path

import yaml

RAIZ = Path(__file__).resolve().parent.parent
TOKEN_SA = '/var/run/secrets/kubernetes.io/serviceaccount'


def recursos():
    saida = subprocess.run(['kubectl', 'kustomize', str(RAIZ)], capture_output=True, text=True, check=True).stdout
    return [r for r in yaml.safe_load_all(saida) if r]


class PersistenciaPushgateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.todos = recursos()
        cls.deploy = next(r for r in cls.todos if r['kind'] == 'Deployment' and r['metadata']['name'] == 'pushgateway')
        cls.pod = cls.deploy['spec']['template']['spec']
        cls.container = next(c for c in cls.pod['containers'] if c['name'] == 'pushgateway')

    def test_M01_metricas_gravadas_em_volume_persistente(self):
        args = dict(a.lstrip('-').split('=', 1) for a in self.container['args'] if '=' in a)
        arquivo = args.get('persistence.file')
        self.assertTrue(arquivo, 'Pushgateway sem --persistence.file')
        # O diretório do arquivo de persistência é um volume montado...
        montagem = next((m for m in self.container['volumeMounts'] if arquivo.startswith(m['mountPath'].rstrip('/') + '/')), None)
        self.assertIsNotNone(montagem, f'{arquivo} não está num volume montado')
        # ...que vem de um PersistentVolumeClaim (não emptyDir)...
        volume = next(v for v in self.pod['volumes'] if v['name'] == montagem['name'])
        self.assertIn('persistentVolumeClaim', volume, f'volume {volume["name"]} não é um PVC: {volume}')
        # ...declarado no mesmo kustomize e no mesmo namespace, com tamanho solicitado
        nome = volume['persistentVolumeClaim']['claimName']
        pvc = next((r for r in self.todos if r['kind'] == 'PersistentVolumeClaim' and r['metadata']['name'] == nome), None)
        self.assertIsNotNone(pvc, f'PVC {nome} não está nos manifestos')
        self.assertEqual(pvc['metadata'].get('namespace'), self.deploy['metadata'].get('namespace'))
        self.assertTrue(pvc['spec']['resources']['requests'].get('storage'))

    def test_M02_estrategia_recreate_com_volume_rwo(self):
        pvcs = {r['metadata']['name']: r for r in self.todos if r['kind'] == 'PersistentVolumeClaim'}
        rwo = [v for v in self.pod['volumes'] if 'persistentVolumeClaim' in v
               and 'ReadWriteOnce' in pvcs.get(v['persistentVolumeClaim']['claimName'], {}).get('spec', {}).get('accessModes', [])]
        if rwo:
            # RollingUpdate subiria o pod novo com o antigo ainda montando o volume (Multi-Attach error)
            self.assertEqual(self.deploy['spec'].get('strategy', {}).get('type'), 'Recreate')
            self.assertEqual(self.deploy['spec'].get('replicas', 1), 1)


def args_de(container):
    return dict(a.lstrip('-').split('=', 1) for a in container.get('args', []) if '=' in a)


class IsolamentoPushgateway(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.todos = recursos()
        cls.deploy = next(r for r in cls.todos if r['kind'] == 'Deployment' and r['metadata']['name'] == 'pushgateway')
        cls.pod = cls.deploy['spec']['template']['spec']
        cls.containers = {c['name']: c for c in cls.pod['containers']}
        cls.pg, cls.proxy = cls.containers['pushgateway'], cls.containers['kube-rbac-proxy']

    def por_tipo(self, tipo):
        return [r for r in self.todos if r['kind'] == tipo]

    def test_M03_pushgateway_so_acessivel_pelo_proxy_com_tls_e_token(self):
        # Pushgateway: só localhost, imagem distroless, sem token
        escuta = args_de(self.pg).get('web.listen-address', '')
        self.assertTrue(escuta.startswith('127.0.0.1:'), f'Pushgateway escutando em {escuta!r}')
        self.assertTrue(self.pg['image'].endswith('-distroless'), self.pg['image'])
        self.assertIs(self.pod.get('automountServiceAccountToken'), False)
        montagens_token = {nome for nome, c in self.containers.items()
                           for m in c.get('volumeMounts', []) if m['mountPath'].rstrip('/') == TOKEN_SA}
        self.assertEqual(montagens_token, {'kube-rbac-proxy'}, 'token montado fora do proxy')

        # Proxy: TLS, autorização por config e upstream apontando para o Pushgateway local
        a = args_de(self.proxy)
        for flag in ('secure-listen-address', 'tls-cert-file', 'tls-private-key-file', 'config-file'):
            self.assertIn(flag, a)
        self.assertEqual(urlparse(a['upstream']).netloc, escuta)
        self.assertEqual(set(a.get('ignore-paths', '').split(',')) - {''}, {'/-/healthy', '/-/ready'})
        porta_proxy = next(p for p in self.proxy['ports'] if p['containerPort'] == int(a['secure-listen-address'].rsplit(':', 1)[1]))

        # Service: só a porta HTTPS do proxy, com certificado da service CA no Secret montado pelo proxy
        svc = next(r for r in self.por_tipo('Service') if r['metadata']['name'] == 'pushgateway')
        self.assertTrue(svc['spec']['ports'])
        self.assertTrue(all(p['targetPort'] in (porta_proxy['name'], porta_proxy['containerPort']) for p in svc['spec']['ports']))
        secret_tls = svc['metadata']['annotations']['service.beta.openshift.io/serving-cert-secret-name']
        self.assertIn(secret_tls, {v['secret']['secretName'] for v in self.pod['volumes'] if 'secret' in v})

        # NetworkPolicy: só a porta do proxy
        np = next(r for r in self.por_tipo('NetworkPolicy') if r['spec']['podSelector']['matchLabels'].get('app') == 'pushgateway')
        portas = {p['port'] for regra in np['spec']['ingress'] for p in regra.get('ports', [])}
        self.assertEqual(portas, {porta_proxy['containerPort']})

        # ServiceMonitor: HTTPS, token de Secret existente e CA de ConfigMap com injeção da service CA
        secrets = {r['metadata']['name'] for r in self.por_tipo('Secret')}
        cms = {r['metadata']['name']: r for r in self.por_tipo('ConfigMap')}
        sm = next(r for r in self.por_tipo('ServiceMonitor') if r['metadata']['name'] == 'pushgateway-monitor')
        for ep in sm['spec']['endpoints']:
            self.assertEqual(ep.get('scheme'), 'https')
            self.assertIn(ep['authorization']['credentials']['name'], secrets)
            cm_ca = cms[ep['tlsConfig']['ca']['configMap']['name']]
            self.assertEqual(cm_ca['metadata']['annotations'].get('service.beta.openshift.io/inject-cabundle'), 'true')

        # CronJob envia por HTTPS para o Service
        cron = next(r for r in self.por_tipo('CronJob'))
        env = {e['name']: e.get('value') for c in cron['spec']['jobTemplate']['spec']['template']['spec']['containers']
               for e in c.get('env', [])}
        self.assertEqual(urlparse(env['PUSHGATEWAY_URL']).scheme, 'https')

    def test_M04_rbac_de_menor_privilegio(self):
        sa_cron = next(r for r in self.por_tipo('CronJob'))['spec']['jobTemplate']['spec']['template']['spec']['serviceAccountName']
        sa_scraper = next(r for r in self.por_tipo('Secret') if r.get('type') == 'kubernetes.io/service-account-token'
                          )['metadata']['annotations']['kubernetes.io/service-account.name']
        sa_proxy = self.pod['serviceAccountName']

        # Recurso autorizado pelo proxy (resourceAttributes) = recurso das Roles
        volume_cfg = next(v for v in self.pod['volumes'] if 'configMap' in v
                          and any(m['name'] == v['name'] for m in self.proxy['volumeMounts']) and v['name'] != 'token-proxy')
        cfg_cm = next(r for r in self.por_tipo('ConfigMap') if r['metadata']['name'] == volume_cfg['configMap']['name'])
        attrs = yaml.safe_load(cfg_cm['data']['config.yaml'])['authorization']['resourceAttributes']
        recurso = f"{attrs['resource']}/{attrs['subresource']}"

        roles = {r['metadata']['name']: r for r in self.por_tipo('Role')}
        verbos = {}
        for rb in self.por_tipo('RoleBinding'):
            for sujeito in rb['subjects']:
                for regra in roles.get(rb['roleRef']['name'], {}).get('rules', []):
                    if recurso in regra.get('resources', []) or '*' in regra.get('resources', []):
                        self.assertEqual(regra.get('resourceNames'), [attrs['name']])
                        verbos.setdefault(sujeito['name'], set()).update(regra['verbs'])
        self.assertEqual(verbos, {sa_cron: {'get', 'update'}, sa_scraper: {'get'}},
                         'só o CronJob escreve (PUT=update) e lê; o scraper só lê; ninguém tem create/delete')

        # A SA do proxy só delega autenticação/autorização
        papeis_proxy = {crb['roleRef']['name'] for crb in self.por_tipo('ClusterRoleBinding')
                        if any(s['name'] == sa_proxy for s in crb['subjects'])}
        papeis_proxy |= {rb['roleRef']['name'] for rb in self.por_tipo('RoleBinding')
                         if any(s['name'] == sa_proxy for s in rb['subjects'])}
        self.assertEqual(papeis_proxy, {'system:auth-delegator'})


if __name__ == '__main__':
    unittest.main()
