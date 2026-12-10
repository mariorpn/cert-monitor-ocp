# Caderno de Testes: cert-monitor

Execute este caderno **depois de qualquer alteração** (playbook, manifestos, alertas, dependências ou imagem).
A parte automatizada roda local e no CI. A parte de cluster valida o que só existe no OpenShift (RBAC, NetworkPolicy, coleta, Alertmanager).

O que cada teste cobre, como funciona e o que investigar quando falha está em [DETALHAMENTO-DOS-TESTES.md](DETALHAMENTO-DOS-TESTES.md).

## 1. Parte automatizada

```bash
tests/run.sh
```

Requisitos locais: `python3` com `ansible-core`, `cryptography` e PyYAML (`pip install -r requirements.txt yamllint ansible-lint`), as collections (`ansible-galaxy collection install -r requirements.yml`), `kubectl`. Opcionais: `kubeconform`, `promtool` e `gitleaks`. Na falta de cada um, o `run.sh` usa a imagem oficial correspondente via `podman` ou `docker` (`ghcr.io/yannh/kubeconform`, `prom/prometheus`, `ghcr.io/gitleaks/gitleaks`). Sem nenhum container runtime, as etapas L04, A01–A08, D01–D02 e S01 são puladas com aviso.

Resultado esperado: `Todas as etapas executadas passaram.` e, no CI, nenhuma etapa pulada.

### Segredos, lint e manifestos
| ID | Verifica | Esperado |
|---|---|---|
| S01 | Varredura de segredos com gitleaks: **todo o histórico do git** e os arquivos atuais, inclusive os não commitados | `no leaks found` nas duas varreduras |
| L01 | `yamllint .` | Sem erros |
| L02 | `ansible-lint check-certs.yaml` | Perfil `production` sem falhas |
| L03 | `kubectl kustomize .` | Manifestos gerados sem erro |
| L04 | `kubeconform -strict` (com schemas de CRDs) | Todos os recursos válidos |
| M01 | Persistência do Pushgateway (`tests/test_manifestos.py`) | O arquivo de `--persistence.file` fica num volume montado que vem de um PVC declarado no kustomize, no mesmo namespace e com tamanho definido |
| M02 | Estratégia do Deployment com volume `ReadWriteOnce` | `strategy: Recreate` e 1 réplica |
| M03 | Isolamento do Pushgateway | Pushgateway só em `127.0.0.1` e com imagem distroless; token montado só no proxy; proxy com TLS, config de autorização e upstream local; Service e NetworkPolicy só na porta HTTPS do proxy; ServiceMonitor com HTTPS, token de Secret e CA da service CA; CronJob enviando por HTTPS |
| M04 | RBAC de menor privilégio | CronJob: só `get` e `update`; scraper: só `get`; ninguém com `create`/`delete`; SA do proxy só com `system:auth-delegator`; recurso das Roles igual ao `resourceAttributes` do proxy |

### Playbook (`tests/test_playbook.py`)
O playbook roda de verdade, sem cluster: os recursos são injetados e um servidor HTTP local faz o papel do Pushgateway.

| ID | Verifica | Esperado |
|---|---|---|
| P01 | Envio ao Pushgateway | Um único `PUT` em `/metrics/job/cert_monitor` |
| P02 | Formato do payload | Formato de exposição válido, HELP/TYPE presentes, **sem séries duplicadas** (o Pushgateway rejeitaria o envio inteiro) |
| P03 | Origens | Secret (base64), ConfigMap `data` e `binaryData` lidos, com `tipo` correto |
| P04 | Bundles | Uma série por certificado, `indice` 0..n na ordem do arquivo |
| P05 | Extensões | `.crt`, `.pem`, `.cer` e `.cert` lidas; `.txt` e `.key` ignoradas |
| P06 | Segredos | Chave privada nunca aparece no payload nem no log |
| P07 | Exclusões padrão (`configmap-exclude.yaml` real) | `openshift-*` (exceto `openshift-config`/`openshift-ingress`), `openshift`, `kube.*`, `default`, `kube-root-ca.crt`, `openshift-service-ca.crt`, `trusted-ca-bundle` e `config-trusted-cabundle` ignorados; nomes parecidos monitorados |
| P08 | PEM inválido | `cert_monitor_parse_errors 1`; o playbook não falha |
| P09 | Contagem | `cert_monitor_certificates` = entradas (séries + PEMs inválidos) |
| P10 | Mesmo certificado em vários recursos | Uma série por recurso, mesmo valor |
| P11 | Data de expiração | Valor = epoch UTC do `notAfter`; label `not_after` no formato `AAAAMMDDhhmmssZ` |
| P12 | Escape do CN | Aspas, barra invertida e quebra de linha não quebram o payload |
| P13 | PEM com CRLF | Certificado lido normalmente |
| P14 | Última execução | `cert_monitor_last_run_timestamp_seconds` próximo do horário atual |
| P15 | Relatório RFC 5280 | CN de 78 bytes, série 0 e série -1 listados com namespace/nome/chave/posição, e continuam exportados |
| P16 | Avisos crus | Com o `PYTHONWARNINGS` do CronJob, nenhum `UserWarning`/`CryptographyDeprecationWarning` no log |
| P17 | Exclusão vazia / ConfigMap ausente | Nada é ignorado, sem erro |
| P18 | Regex de exclusão inválida | Playbook falha (Job com erro, visível) e **nada é enviado** (o estado anterior não é apagado) |
| P19 | **Renovação** | Na varredura seguinte, a série antiga (`not_after` antigo) sai e só a nova é enviada, via `PUT` |
| P20 | Recurso removido | Some das métricas na varredura seguinte |
| P21 | Pushgateway fora do ar | Playbook falha (Job com erro), não é silencioso |
| P22 | DoS por regex | Busca de PEM em 1 MiB malicioso em menos de 2 s |
| P23 | ConfigMap malicioso | A varredura conclui e os demais certificados são exportados |
| P24 | Primeira execução (Pushgateway vazio) | Nenhuma `cert_renewed_timestamp_seconds` |
| P25 | **Certificado renovado** | `cert_renewed_timestamp_seconds` com horário ≈ agora e os mesmos labels do certificado novo; certificado inalterado e recurso novo não são marcados |
| P26 | Renovação para validade menor | Também é detectada |
| P27 | Bundle reordenado | Não é renovação |
| P28 | Marcação nas varreduras seguintes | Mantida com o horário original por até 7 dias e descartada depois disso |
| P29 | Estado anterior indisponível (HTTP 500) | Varredura e envio normais, sem marcar renovações |
| P31 | Token da ServiceAccount no envio | GET e PUT com `Authorization: Bearer <token>`; sem arquivo de token, nenhum header; o token nunca aparece no log |
| P32 | TLS validado com a CA do serviço | Com a CA correta, envio normal; com outra CA, o playbook falha e nada é enviado; o token nunca aparece no log |
| P30 | Certificados únicos e resumo da varredura | `cert_monitor_unique_certificates` = certificados distintos; o log traz Secrets/ConfigMaps lidos, ignorados por namespace e por nome, entradas, únicos, erros e renovações com as contagens corretas |

### Regras de alerta (`tests/alertas.test.yaml`, via `promtool test rules`)
| ID | Verifica | Esperado |
|---|---|---|
| A01 | 20 dias e já expirado | `CertificateExpiringCritical`, com o texto renderizado |
| A02 | 45 dias / 90 dias | `CertificateExpiringSoon` só para 45; nada para 90 |
| A03 | **Renovação** | O alerta crítico da série antiga resolve quando ela some e a nova (400 dias) aparece |
| A04 | Última varredura há mais de 26h | `CertMonitorStale` (nada às 25h) |
| A05 | Monitor presente | Sem `CertMonitorAbsent` |
| A06 | Métricas ausentes | `CertMonitorAbsent` só depois de 1h |
| A07 | Erros de análise | `CertMonitorParseErrors` depois de 1m |
| A08 | **Aviso de renovação** | `CertificateRenewed` ativo 1h depois da renovação e resolvido depois de 24h |

### Dashboard (`grafana/cert-monitor-dashboard.json`, via `tests/dashboard_promql.py` + `promtool`)
| ID | Verifica | Esperado |
|---|---|---|
| D01 | Sintaxe de todas as consultas do dashboard | `promtool check rules` sem erros |
| D02 | Resultado das consultas principais sobre séries sintéticas | Situação (renovado > expirado > ≤ 30 > 31–60 > OK, inclusive renovado para validade curta), contadores do resumo, faixas e renovados corretos; o verde some depois de 24h |

## 2. Parte no cluster (manual)

Faça logo após o deploy. Use `NS=cert-monitor`.

| ID | Passo | Esperado |
|---|---|---|
| C01 | `oc apply -k .` e `oc start-build ansible-cert-monitor-build --from-dir=. --follow -n $NS` | Build `Complete` |
| C02 | `oc get pods -n $NS -l app=pushgateway` | Pushgateway `Running`, `READY 1/1` |
| C03 | `JOB=teste-$(date +%s); oc create job --from=cronjob/cert-monitor-cron $JOB -n $NS; oc wait --for=condition=complete job/$JOB -n $NS --timeout=10m` | Job concluído |
| C04 | `oc logs job/$JOB -n $NS \| grep -E 'failed=\|errantly\|Warning:'` | `failed=0`; nenhum `errantly sent data directly to stderr` |
| C05 | Observe → Metrics: `cert_monitor_last_run_timestamp_seconds`, `cert_monitor_certificates`, `cert_monitor_parse_errors` | Última execução recente; contagens coerentes com execuções anteriores |
| C06 | Observe → Metrics: `count by (cert_namespace,tipo,name,key,indice) (cert_not_after_timestamp_seconds) > 1` | Vazio (nenhuma posição com dois certificados ao mesmo tempo) |
| C07 | Observe → Alerting → Alerting rules, filtro `cert-monitor` | As 5 regras carregadas, sem erro |
| C08 | **Renovação ponta a ponta.** Veja o roteiro abaixo | O alerta dispara e resolve depois da renovação |
| C09 | NetworkPolicy: `oc run np-teste -n default --rm -i --restart=Never --image=registry.access.redhat.com/ubi9/ubi-minimal -- curl -sk -m 5 https://pushgateway.cert-monitor.svc:9092/-/ready; echo rc=$?` | Falha por timeout (rc ≠ 0): pods de fora não alcançam o Pushgateway |
| C10 | Token só no proxy: `oc get pod -n $NS -l app=pushgateway -o jsonpath='{range .items[0].spec.containers[*]}{.name}{": "}{.volumeMounts[*].mountPath}{"\n"}{end}'` | `pushgateway: /data` (sem token); `kube-rbac-proxy:` inclui `/var/run/secrets/kubernetes.io/serviceaccount` |
| C11 | Secrets ignorados por tipo: `oc logs job/$JOB -n $NS` não deve mencionar secrets `kubernetes.io/service-account-token`, `dockercfg`, `dockerconfigjson` ou `helm.sh/release.v1`; e `cert_not_after_timestamp_seconds{name=~"builder-dockercfg.*\|.*-token-.*"}` deve estar vazio | Nenhuma série desses tipos |
| C12 | Dashboard: importe `grafana/cert-monitor-dashboard.json` seguindo `grafana/README.md` | Todos os painéis carregam sem erro; o filtro Namespace lista os namespaces monitorados; os números do resumo batem com C05 |
| C13 | Persistência do Pushgateway: `oc get pvc pushgateway-data -n $NS` e, depois de uma varredura, `oc delete pod -n $NS -l app=pushgateway` | PVC `Bound`; o pod novo sobe sozinho e, em Observe → Metrics, `cert_monitor_certificates` e `cert_renewed_timestamp_seconds` continuam presentes logo após o restart, sem esperar a próxima varredura; `CertMonitorAbsent` não dispara |
| C14 | Autenticação e autorização do Pushgateway: siga o roteiro C14 abaixo | 401 sem token; 200 na coleta com o token do scraper e 403 no PUT; 200 no GET do estado com o token do CronJob e 403 no DELETE; alvo `up` em Observe → Targets |

### Roteiro C08: renovação ponta a ponta
```bash
NS=cert-monitor; T=cert-monitor-teste
oc create namespace $T
# 1) certificado que vence em 10 dias
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=teste-renovacao" \
  -days 10 -keyout /tmp/t.key -out /tmp/t.crt
oc create secret tls teste-renovacao -n $T --cert=/tmp/t.crt --key=/tmp/t.key
JOB=teste-$(date +%s); oc create job --from=cronjob/cert-monitor-cron $JOB -n $NS
oc wait --for=condition=complete job/$JOB -n $NS --timeout=10m
```
Esperado: em até ~2 min, `ALERTS{alertname="CertificateExpiringCritical",name="teste-renovacao"}` fica `firing` (Observe → Alerting).

```bash
# 2) renovação: certificado de 400 dias no mesmo Secret
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=teste-renovacao" \
  -days 400 -keyout /tmp/t.key -out /tmp/t.crt
oc create secret tls teste-renovacao -n $T --cert=/tmp/t.crt --key=/tmp/t.key --dry-run=client -o yaml | oc apply -f -
JOB=teste-$(date +%s); oc create job --from=cronjob/cert-monitor-cron $JOB -n $NS
oc wait --for=condition=complete job/$JOB -n $NS --timeout=10m
```
Esperado: `cert_not_after_timestamp_seconds{name="teste-renovacao"}` mostra **uma única** série, com o `not_after` novo, e o alerta crítico resolve em poucos minutos. `cert_renewed_timestamp_seconds{name="teste-renovacao"}` existe, o alerta `CertificateRenewed` fica `firing` e, no dashboard, a linha aparece como **✔ Renovado** (verde) na tabela Certificados e em Renovados nos últimos 7 dias.

```bash
# 3) limpeza (as séries somem na próxima varredura)
oc delete namespace $T; rm -f /tmp/t.key /tmp/t.crt
JOB=teste-$(date +%s); oc create job --from=cronjob/cert-monitor-cron $JOB -n $NS
```

### Roteiro C14: autenticação e autorização do Pushgateway
Roda curl de dentro do namespace (o pod de teste recebe o label `app=cert-monitor`, para passar pela NetworkPolicy) e valida o TLS com a service CA, que o OpenShift monta no pod.
```bash
NS=cert-monitor; URL=https://pushgateway.cert-monitor.svc:9092
SCRAPER=$(oc get secret pushgateway-scraper-token -n $NS -o jsonpath='{.data.token}' | base64 -d)
CRON=$(oc create token cert-monitor-sa -n $NS --duration=10m)
oc run c14 -n $NS --rm -i --restart=Never --labels=app=cert-monitor \
  --image=registry.access.redhat.com/ubi9/ubi-minimal --env=URL=$URL --env=SCRAPER=$SCRAPER --env=CRON=$CRON -- bash -c '
  CA=/var/run/secrets/kubernetes.io/serviceaccount/service-ca.crt
  c() { curl -s --cacert $CA -o /dev/null -w "%{http_code}" "$@"; }
  echo "sem token, PUT:        $(c -X PUT --data-binary "x 1" $URL/metrics/job/teste)   (esperado 401)"
  echo "scraper, GET /metrics: $(c -H "Authorization: Bearer $SCRAPER" $URL/metrics)   (esperado 200)"
  echo "scraper, PUT:          $(c -H "Authorization: Bearer $SCRAPER" -X PUT --data-binary "x 1" $URL/metrics/job/teste)   (esperado 403)"
  echo "CronJob, GET estado:   $(c -H "Authorization: Bearer $CRON" $URL/api/v1/metrics)   (esperado 200)"
  echo "CronJob, DELETE:       $(c -H "Authorization: Bearer $CRON" -X DELETE $URL/metrics/job/cert_monitor)   (esperado 403)"'
```
Esperado: os cinco códigos acima. Além disso, o Job manual (C03) envia normalmente e, em Observe → Targets, o alvo `pushgateway-monitor` está `up`. Os tokens passam pelo ambiente de um pod temporário, removido no fim (`--rm`).

## 3. Registro de execuções
| Data | Commit / alteração | Automatizado | Cluster (C01–C14) | Responsável | Observações |
|---|---|---|---|---|---|
| | | | | | |
